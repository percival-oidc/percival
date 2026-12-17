#!/usr/bin/env bash
# End-to-end QA: builds Percival, starts it with its own config.yaml and goes through every
# flow with curl, the way an app would. It needs curl, jq, openssl and xxd.
#
#   ./scripts/qa.sh            # port 18181
#   QA_PORT=9999 ./scripts/qa.sh
#
# Percival is its own workload identity platform here: the k8s-orders client stands in for
# a Kubernetes service account. Its client_credentials token, with the default workload
# audience, is what orders-api presents as client_assertion for OBO.
set -uo pipefail

PORT=${QA_PORT:-18181}
ISSUER="http://localhost:$PORT"
REDIRECT="http://localhost:8000/callback"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PASSED=0
FAILED=0

cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

for tool in curl jq openssl xxd go; do
  command -v "$tool" >/dev/null || { echo "missing $tool"; exit 2; }
done

# ---------- helpers

pass() { PASSED=$((PASSED + 1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  \033[31m✗\033[0m %s\n' "$1"; [[ -n "${2:-}" ]] && printf '      %s\n' "$2"; }
section() { printf '\n\033[1m%s\033[0m\n' "$1"; }

# expect NAME ACTUAL EXPECTED
expect() {
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1" "got '$2', want '$3'"; fi
}

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

b64url_decode() {
  local s
  s=$(printf '%s' "$1" | tr '_-' '/+')
  case $(( ${#s} % 4 )) in 2) s="$s==" ;; 3) s="$s=" ;; esac
  printf '%s' "$s" | openssl base64 -d -A
}

# claims TOKEN: the JWT's payload as JSON
claims() { b64url_decode "$(printf '%s' "$1" | cut -d. -f2)"; }

# typ TOKEN: the JWT's typ header
typ() { b64url_decode "$(printf '%s' "$1" | cut -d. -f1)" | jq -r .typ; }

pkce_challenge() { printf '%s' "$1" | openssl dgst -sha256 -binary | b64url; }

# request METHOD PATH [curl args...]: sets STATUS, BODY and LOCATION
request() {
  local method=$1 path=$2
  shift 2
  STATUS=$(curl -s -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' -X "$method" "$ISSUER$path" "$@")
  BODY=$(cat "$WORK/body")
  LOCATION=$(grep -i '^location:' "$WORK/headers" | cut -d' ' -f2- | tr -d '\r')
}

# param URL NAME: a query parameter of URL
param() { printf '%s' "$1" | sed -n "s/.*[?&]$2=\([^&]*\).*/\1/p"; }

# field HTML NAME: the value of a hidden field
field() { printf '%s' "$1" | sed -n "s/.*name=\"$2\" value=\"\([^\"]*\)\".*/\1/p" | head -1; }

# authorize_query CLIENT SCOPE VERIFIER [extra...]: sets Q to the curl arguments of an
# /authorize request (as arrays: macOS ships bash 3.2, without mapfile). AUTH_REDIRECT
# changes its redirect_uri.
authorize_query() {
  local client=$1 scope=$2 verifier=$3
  shift 3
  Q=(--data-urlencode "client_id=$client" --data-urlencode "redirect_uri=${AUTH_REDIRECT:-$REDIRECT}"
    --data-urlencode "response_type=code" --data-urlencode "scope=$scope"
    --data-urlencode "state=st-1" --data-urlencode "nonce=n-1")
  if [[ -n "$verifier" ]]; then
    Q+=(--data-urlencode "code_challenge=$(pkce_challenge "$verifier")" --data-urlencode "code_challenge_method=S256")
  fi
  local extra
  for extra in "$@"; do Q+=(--data-urlencode "$extra"); done
}

# login CLIENT SCOPE VERIFIER USERNAME [PASSWORD]: like a browser, shows the login screen,
# signs in and sets CODE from the redirect (and LOCATION to the redirect)
login() {
  local client=$1 scope=$2 verifier=$3 username=$4 password=${5:-}
  authorize_query "$client" "$scope" "$verifier"
  local q=("${Q[@]}")
  request GET /authorize -G "${q[@]}"
  [[ $STATUS == 200 ]] || { echo "login screen: $STATUS" >&2; CODE=; return 1; }
  local form=("${q[@]}" --data-urlencode "username=$username")
  [[ -n "$password" ]] && form+=(--data-urlencode "password=$password")
  request POST /authorize "${form[@]}"
  CODE=$(param "$LOCATION" code)
}

# token [curl args...]: posts to /token; sets STATUS and BODY
token() { request POST /token "$@"; }

redeem() { # redeem CODE CLIENT VERIFIER [curl args...]
  local code=$1 client=$2 verifier=$3
  shift 3
  token -d grant_type=authorization_code -d "code=$code" -d "client_id=$client" \
    --data-urlencode "redirect_uri=$REDIRECT" -d "code_verifier=$verifier" "$@"
}

# ---------- setup: a key for the batch client (private_key_jwt) and the config

section "Setup"
openssl genrsa -out "$WORK/batch.pem" 2048 2>/dev/null
N=$(openssl rsa -in "$WORK/batch.pem" -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)

cat >"$WORK/config.yaml" <<EOF
issuer: $ISSUER
users:
  - username: alice
    claims: {name: Alice Perez, preferred_username: alice@example.com, employee_id: 12345}
  - username: bob
    password: bob
    claims: {name: Bob Silva, email: bob@example.com}
clients:
  - client_id: web-app             # public: PKCE
    redirect_uris: [$REDIRECT]
  - client_id: bff                 # confidential: secret
    client_secret: bff-secret
    redirect_uris: [$REDIRECT]
  - client_id: orders-api          # an API that calls inventory on behalf of users
    identifier_uris: [api://orders]
    federated_credentials:
      - issuer: $ISSUER
        subject: k8s-orders
  - client_id: inventory-api
    identifier_uris: [api://inventory]
  - client_id: k8s-orders          # plays the platform that hands orders-api its workload token
    client_secret: platform-secret
  - client_id: reports             # client_credentials with a secret
    client_secret: reports-secret
    roles: [orders.read]
  - client_id: batch               # private_key_jwt
    roles: [inventory.write]
    jwks:
      keys:
        - {kty: RSA, kid: batch-1, alg: RS256, e: AQAB, n: $N}
EOF

(cd "$ROOT" && go build -o "$WORK/percival" ./cmd) || { echo "build failed"; exit 1; }
PORT=$PORT CONFIG_FILE="$WORK/config.yaml" LOG_LEVEL=error "$WORK/percival" >"$WORK/log" 2>&1 &
PID=$!
for _ in $(seq 50); do
  curl -sf "http://localhost:$PORT/readyz" >/dev/null && break
  sleep 0.1
done
if ! curl -sf "http://localhost:$PORT/readyz" >/dev/null; then
  echo "Percival didn't start:"; cat "$WORK/log"; exit 1
fi
pass "Percival is up on $ISSUER"

# ---------- discovery

section "Discovery and JWKS"
request GET /.well-known/openid-configuration
expect "issuer" "$(jq -r .issuer <<<"$BODY")" "$ISSUER"
expect "form_post is supported" "$(jq '.response_modes_supported | index("form_post") != null' <<<"$BODY")" true
expect "private_key_jwt is supported" \
  "$(jq '.token_endpoint_auth_methods_supported | index("private_key_jwt") != null' <<<"$BODY")" true
request GET /jwks
expect "JWKS has an RSA key" "$(jq -r '.keys[0].kty' <<<"$BODY")" RSA

# ---------- authorization code, public client

section "Authorization Code + PKCE (public client)"
login web-app "openid profile offline_access api://orders/access" verifier-1 alice
[[ -n "$CODE" ]] && pass "alice signs in with a click and gets a code" || fail "alice gets a code" "$LOCATION"
expect "state comes back" "$(param "$LOCATION" state)" st-1
redeem "$CODE" web-app verifier-1
expect "the code redeems" "$STATUS" 200
ID_TOKEN=$(jq -r .id_token <<<"$BODY")
USER_AT=$(jq -r .access_token <<<"$BODY")
REFRESH=$(jq -r .refresh_token <<<"$BODY")
ID=$(claims "$ID_TOKEN")
AT=$(claims "$USER_AT")
expect "id_token aud is web-app" "$(jq -r .aud <<<"$ID")" web-app
expect "id_token carries the nonce" "$(jq -r .nonce <<<"$ID")" n-1
expect "id_token carries employee_id" "$(jq -r .employee_id <<<"$ID")" 12345
expect "access token aud is orders-api" "$(jq -r .aud <<<"$AT")" orders-api
expect "access token scp is access" "$(jq -r .scp <<<"$AT")" access
expect "access token typ is at+jwt (RFC 9068)" "$(typ "$USER_AT")" at+jwt
expect "id_token typ is JWT" "$(typ "$ID_TOKEN")" JWT
ALICE_SUB=$(jq -r .sub <<<"$ID")

redeem "$CODE" web-app verifier-1
expect "a code works only once" "$(jq -r .error <<<"$BODY")" invalid_grant

login web-app openid verifier-2 alice
redeem "$CODE" web-app wrong-verifier
expect "a wrong code_verifier is rejected" "$(jq -r .error <<<"$BODY")" invalid_grant

authorize_query web-app openid ""
request GET /authorize -G "${Q[@]}"
expect "a public client without PKCE is sent back invalid_request" "$(param "$LOCATION" error)" invalid_request

# ---------- login screen

section "Login screen"
authorize_query web-app openid verifier-3
request POST /authorize "${Q[@]}" --data-urlencode username=bob --data-urlencode password=nope
expect "a wrong password shows the form again (401)" "$STATUS" 401
request POST /authorize "${Q[@]}" --data-urlencode username=bob --data-urlencode password=bob
expect "the right password redirects (302)" "$STATUS" 302
request POST /authorize "${Q[@]}" --data-urlencode username=nobody --data-urlencode password=x
expect "an unknown user shows the form again (401)" "$STATUS" 401
request POST /authorize "${Q[@]}" -d action=cancel
expect "Cancel sends access_denied" "$(param "$LOCATION" error)" access_denied

authorize_query web-app openid verifier-3 login_hint=bob
request GET /authorize -G "${Q[@]}"
[[ "$BODY" == *'name="username" value="bob"'* ]] && pass "login_hint fills the username" || fail "login_hint fills the username"

authorize_query unknown-app openid verifier-3
request GET /authorize -G "${Q[@]}"
expect "an unknown client_id shows an error on screen (400)" "$STATUS" 400
AUTH_REDIRECT=http://evil.example/cb authorize_query web-app openid verifier-3
request GET /authorize -G "${Q[@]}"
expect "an unregistered redirect_uri shows an error on screen (400)" "$STATUS" 400

# ---------- form_post

section "response_mode=form_post"
authorize_query web-app openid verifier-4 response_mode=form_post
request POST /authorize "${Q[@]}" --data-urlencode username=alice
expect "signing in answers with the form post page (200)" "$STATUS" 200
[[ "$BODY" == *"action=\"$REDIRECT\""* ]] && pass "the page posts to redirect_uri" || fail "the page posts to redirect_uri"
expect "the page carries the state" "$(field "$BODY" state)" st-1
redeem "$(field "$BODY" code)" web-app verifier-4
expect "the posted code redeems" "$STATUS" 200
request POST /authorize "${Q[@]}" -d action=cancel
expect "Cancel is posted too" "$(field "$BODY" error)" access_denied

# ---------- userinfo and refresh

section "userinfo and refresh"
request GET /userinfo -H "Authorization: Bearer $USER_AT"
expect "userinfo returns alice" "$(jq -r .sub <<<"$BODY")" "$ALICE_SUB"
request GET /userinfo -H "Authorization: Bearer $ID_TOKEN"
expect "userinfo rejects an id_token (401)" "$STATUS" 401
token -d grant_type=refresh_token -d client_id=web-app -d "refresh_token=$REFRESH"
expect "the refresh token works" "$STATUS" 200
expect "and returns a new one" "$(jq -r '.refresh_token != null and .refresh_token != "'"$REFRESH"'"' <<<"$BODY")" true
token -d grant_type=refresh_token -d client_id=web-app -d "refresh_token=$REFRESH"
expect "the old refresh token no longer works" "$(jq -r .error <<<"$BODY")" invalid_grant

# ---------- confidential client

section "Authorization Code (confidential client)"
login bff openid verifier-5 alice
redeem "$CODE" bff verifier-5 -u bff:bff-secret
expect "secret in Basic auth" "$STATUS" 200
login bff openid verifier-5 alice
redeem "$CODE" bff verifier-5 -d client_secret=bff-secret
expect "secret in the body" "$STATUS" 200
login bff openid verifier-5 alice
redeem "$CODE" bff verifier-5 -u bff:wrong
expect "a wrong secret is rejected (401)" "$STATUS" 401
login bff openid verifier-5 alice
redeem "$CODE" bff verifier-5
expect "no secret is rejected (401)" "$STATUS" 401

# ---------- client_credentials

section "client_credentials"
token -u reports:reports-secret -d grant_type=client_credentials -d scope=api://orders/.default
expect "with a secret" "$STATUS" 200
APP=$(claims "$(jq -r .access_token <<<"$BODY")")
expect "app token aud is orders-api" "$(jq -r .aud <<<"$APP")" orders-api
expect "app token carries the roles" "$(jq -c .roles <<<"$APP")" '["orders.read"]'
expect "app token is idtyp app" "$(jq -r .idtyp <<<"$APP")" app

# ---------- private_key_jwt

section "private_key_jwt"
batch_assertion() {
  local header payload sig
  header=$(printf '{"alg":"RS256","typ":"JWT","kid":"batch-1"}' | b64url)
  payload=$(jq -cn --arg aud "$ISSUER/token" --arg jti "$1" --argjson exp $(($(date +%s) + 300)) \
    '{iss: "batch", sub: "batch", aud: $aud, exp: $exp, jti: $jti}' | b64url)
  sig=$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -sign "$WORK/batch.pem" | b64url)
  printf '%s.%s.%s' "$header" "$payload" "$sig"
}
ASSERTION=$(batch_assertion "jti-$RANDOM-$RANDOM")
JWT_BEARER=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
token -d grant_type=client_credentials -d client_id=batch -d scope=api://inventory/.default \
  -d "client_assertion_type=$JWT_BEARER" -d "client_assertion=$ASSERTION"
expect "batch authenticates with its own key" "$STATUS" 200
expect "and gets a token for inventory-api" "$(claims "$(jq -r .access_token <<<"$BODY")" | jq -r .aud)" inventory-api
token -d grant_type=client_credentials -d client_id=batch -d scope=api://inventory/.default \
  -d "client_assertion_type=$JWT_BEARER" -d "client_assertion=$ASSERTION"
expect "the same assertion doesn't work twice (401)" "$STATUS" 401

# ---------- OBO with workload identity, Percival being its own platform

section "On-Behalf-Of with workload identity (Percival as the platform)"
token -u k8s-orders:platform-secret -d grant_type=client_credentials \
  -d scope=api://percival/token-exchange/.default
WORKLOAD=$(jq -r .access_token <<<"$BODY")
expect "the platform hands out a workload token" "$STATUS" 200
expect "an app token is at+jwt too" "$(typ "$WORKLOAD")" at+jwt
expect "with the default workload audience" "$(claims "$WORKLOAD" | jq -r .aud)" api://percival/token-exchange

obo() { # obo CLIENT_ASSERTION USER_TOKEN
  token -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer -d requested_token_use=on_behalf_of \
    -d client_id=orders-api -d "client_assertion_type=$JWT_BEARER" -d "client_assertion=$1" \
    -d "assertion=$2" -d scope=api://inventory/.default
}
obo "$WORKLOAD" "$USER_AT"
expect "orders-api exchanges alice's token" "$STATUS" 200
OBO=$(claims "$(jq -r .access_token <<<"$BODY")")
expect "for a token of the same user" "$(jq -r .sub <<<"$OBO")" "$ALICE_SUB"
expect "for inventory-api" "$(jq -r .aud <<<"$OBO")" inventory-api
expect "issued to orders-api" "$(jq -r .azp <<<"$OBO")" orders-api
expect "keeping alice's claims" "$(jq -r .employee_id <<<"$OBO")" 12345

obo "$WORKLOAD" "$ID_TOKEN"
expect "a token meant for another app is rejected" "$(jq -r .error <<<"$BODY")" invalid_grant
token -u reports:reports-secret -d grant_type=client_credentials -d scope=api://percival/token-exchange/.default
obo "$(jq -r .access_token <<<"$BODY")" "$USER_AT"
expect "a workload token of another subject is rejected" "$(jq -r .error <<<"$BODY")" invalid_client
obo not-a-jwt "$USER_AT"
expect "a malformed client_assertion is rejected" "$(jq -r .error <<<"$BODY")" invalid_client

# ---------- logout

section "Logout"
request GET "/logout?post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8000%2F&state=bye"
expect "logout redirects back with the state" "$LOCATION" "http://localhost:8000/?state=bye"

# ---------- result

printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[[ $FAILED == 0 ]]
