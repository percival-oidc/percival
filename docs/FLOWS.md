# Flows

## Endpoints

| Endpoint | |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery |
| `GET /jwks` | Public keys |
| `GET /authorize`, `POST /authorize` | The login screen, and signing in (`response_type=code`, PKCE `S256` or `plain`, `response_mode` `query` or `form_post`, `login_hint`) |
| `POST /token` | `authorization_code`, `refresh_token`, `client_credentials`, and `jwt-bearer` for OBO |
| `GET/POST /userinfo` | Claims of the access token's user |
| `GET /logout` | Redirects to `post_logout_redirect_uri`, with `state` |
| `GET /` | Issuer, users and registered apps |
| `GET /livez`, `GET /readyz` | Health checks |

When `issuer` has a path, the OIDC endpoints live under it. Health checks and the optional
metadata identity endpoint use paths from the server root.

## Metadata identity

To enable `GET /metadata/identity`, configure the numeric ID of a test service account.

```yaml
metadata_identity:
  service_account_id: "123456789012345678901"
```

```sh
curl -G -H 'Metadata-Flavor: Google' \
  --data-urlencode 'audience=api://AzureADTokenExchange' \
  http://localhost:8080/metadata/identity
```

The response is a plain-text ID token signed by Percival. Its `sub` is the configured service
account ID, and its `aud` is the requested audience. It uses Percival's issuer and token lifetime.
The optional `format` and `licenses` query parameters are accepted for Google client compatibility.
The response contains service account claims in either format. VM details and licenses are omitted.

## What is standard

| Feature | Spec |
|---|---|
| Discovery, JWKS, id_token, `/userinfo` | OpenID Connect Core and Discovery |
| Authorization Code, refresh token, `client_credentials` | OAuth 2.0 (RFC 6749) |
| PKCE | RFC 7636, required for public apps as in OAuth 2.1 |
| `response_mode=form_post` | OAuth 2.0 Form Post Response Mode |
| `login_hint` | OpenID Connect Core |
| Apps authenticating with a key of their own (`private_key_jwt`) | OpenID Connect Core 9, RFC 7523 |
| Logout | OpenID Connect RP-Initiated Logout |
| Apps authenticating with a JWT (workload identity) | RFC 7523, `client_assertion` |
| Access tokens with `typ: at+jwt`, `client_id` and `jti` | RFC 9068 (JWT Profile for OAuth 2.0 Access Tokens) |
| `subject_type: pairwise` | OpenID Connect Core 8 |
| OBO | The `jwt-bearer` grant of RFC 7523, plus `requested_token_use=on_behalf_of` |

What is not:

- **OBO.** The standard way to exchange a token for another is Token Exchange (RFC 8693), which the provider doesn't implement yet.
- **The access token's audience** comes from the scope (below).
- **Some claims:** `scp` is a space separated string, and tokens carry `oid`, `azp`, `uti`, `ver`, `idtyp` and, when set, `tid`.
- **Pairwise subjects** are computed per audience (the app that gets the id_token, the API that gets the access token), rather than per sector of `redirect_uri` hosts.

Other providers use other claims, like `uid` or `hd`. Add them to the users' `claims` in `config.yaml`.

## Login

1. The app sends the browser to `/authorize` with `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`, `nonce` and a PKCE `code_challenge`. PKCE is required for public apps, which have no secret to protect their codes, and recommended for confidential ones. `login_hint` types the username in the form beforehand.
2. The provider checks that `client_id` is registered (or that it runs in permissive mode) and that `redirect_uri` is one of its `redirect_uris`, then shows the login screen.
3. The user signs in with the username and password form, or picks a user from the list below it. A user without a password signs in with any password, or with a click; a user with one must type it. A wrong password, or a user that doesn't exist, shows an error and asks again without telling the app. Signing in redirects to `redirect_uri` with `code` and `state`.
4. **Cancel** redirects to `redirect_uri` with `error=access_denied` and `state`, which is what a real provider sends when the user doesn't consent.
5. The app redeems the code at `/token` with `grant_type=authorization_code`, the same `redirect_uri` and the `code_verifier`. A confidential app authenticates too, with its secret or a client assertion; a public one sends only its `client_id`.

The answer goes in the query of `redirect_uri` by default. With `response_mode=form_post`, the provider answers with a page that posts `code` and `state` (or `error`) to `redirect_uri`, so they don't show in the URL.

A code works once and lasts 5 minutes. The provider keeps no session, so every login shows the login screen again.

When `client_id` or `redirect_uri` are wrong there is nowhere safe to send the browser, so the error shows on screen. Any other error goes back to the app in the redirect, as `error` and `error_description`.

## Scopes and audience

- `openid`, `profile`, `email` and `offline_access` are OIDC scopes. `openid` returns an id_token; `offline_access` returns a refresh token.
- `api://orders/access` asks for an access token for `api://orders`, with `scp: "access"`.
- `api://orders/.default` asks for the same without `scp`.
- Access tokens say what they are with `typ: at+jwt` in their header (RFC 9068); id_tokens have `typ: JWT`. `/userinfo` and OBO take only access tokens, so an id_token can't be used as one.
- Without a resource scope, the access token is for the app itself (`aud` is its `client_id`).
- When a registered app lists the resource in `identifier_uris`, the token's `aud` is that app's `client_id`.
- Scopes for two different resources in one request are an error.

## Subjects

With `subject_type: public` (the default), a user has the same `sub` in every token. With `subject_type: pairwise`, each audience gets its own `sub` for the user: the app in its id_token, the API in its access tokens. `oid` stays the same everywhere, so use it to recognize a user across apps.

- The same app always gets the same `sub` for a user, so its sessions and data keep working.
- `/userinfo` answers with the `sub` of the app's id_token, as OpenID Connect asks, whatever API the access token was for.
- An API gets the same `sub` for a user whether the token comes from a login or from OBO.

Pairwise subjects catch code that takes `sub` for a user ID shared across apps, which breaks with providers that make it pairwise.

## Refresh tokens

Each refresh token works once: refreshing returns a new one. A refresh returns a new id_token too. Sending `scope` asks for a token for another resource with the same refresh token.

## Client credentials

A confidential app gets a token of its own with `grant_type=client_credentials` and a single `<resource>/.default` scope. The token has `sub`, `oid` and `azp` set to the `client_id`, `idtyp: "app"`, and the app's `roles`.

## On-Behalf-Of

An API (a confidential app) exchanges the user token it got for a token of the same user for a downstream API:

```sh
curl -X POST http://localhost:8080/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d requested_token_use=on_behalf_of \
  -d client_id=orders-api \
  -d client_secret=dev-secret \
  -d assertion="$USER_ACCESS_TOKEN" \
  -d scope=api://downstream/.default
```

- The `assertion` must be a user token issued by this provider, with an `aud` that is the calling app's `client_id` or one of its `identifier_uris`.
- The new token keeps the user's claims, and its `azp` is the app that made the exchange.
- OBO returns no id_token. `offline_access` in the scope adds a refresh token.

## Workload identity

Instead of `client_secret`, an app can authenticate with a JWT that its platform gives it: a Kubernetes service account token, a GCP identity token, a GitHub Actions token. The app's `federated_credentials` say which ones to trust.

```sh
curl -X POST http://localhost:8080/token \
  ... \
  -d client_id=orders-api \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion="$(cat /var/run/secrets/tokens/workload-token)"
```

The assertion must:

- come from an issuer in the app's `federated_credentials`, with the matching `subject`. Both are compared exactly: `https://issuer` and `https://issuer/` are different issuers;
- have one of that credential's `audiences`. Without them, it needs `workload_identity.default_audience`, which is `api://percival/token-exchange` unless you set it. Match it to what your platform puts in the token: every app's workload tokens usually share one audience;
- be signed with a key from the issuer's JWKS. The provider finds it through the issuer's `/.well-known/openid-configuration` and keeps the keys 10 minutes;
- be unexpired.

Workload identity works for any request to `/token`: OBO, `client_credentials`, or redeeming codes.

## private_key_jwt

An app can also sign the assertion itself, with a key of its own, instead of getting it from a platform. Register its public keys with `jwks_uri` or `jwks`, and send the same `client_assertion_type` and `client_assertion` as above. The assertion must:

- have the app's `client_id` as `iss` and `sub`. That's how the provider tells it from a workload identity token;
- have the issuer or the token endpoint (`<issuer>/token`) in `aud`;
- be signed with one of the app's keys, RS256, PS256 or ES256. Keys from `jwks_uri` are kept 10 minutes;
- be unexpired, and carry a `jti`. An assertion works only once.

### Trying it locally

The simplest way is to let Percival be its own platform: register a client that stands in for the service account, and a federated credential whose issuer is Percival's own `issuer`. `scripts/qa.sh` does exactly that. To keep the two apart, run a second copy of the provider on another port, with `permissive: true`, as the "platform": it then hands a token to any service account that asks.

1. Ask it for a token with `grant_type=client_credentials`, `client_id=system:serviceaccount:orders:api`, any `client_secret` and `scope=api://percival/token-exchange/.default`. That token's `sub` is the `client_id` you asked with, and its `aud` is `api://percival/token-exchange`.
2. Register a federated credential with that copy's issuer and `system:serviceaccount:orders:api` as subject.
3. Use the token as `client_assertion`.
