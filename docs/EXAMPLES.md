# Examples

Configurations for common flows, and for standing in for a few well-known providers. Every example is a complete `config.yaml`: copy it, then change the users, claims and apps to yours.

Two habits make the switch painless:

- **Reuse your apps' real `client_id`s.** Then the only thing your app changes in development is the issuer (or authority, or discovery URL).
- **Give users the claims your app reads**, with the same names and types as the real provider. Percival puts them as they are in the id_token, the access token and `/userinfo`.

Percival always adds `sub`, `oid`, `preferred_username` and `name` when a user doesn't set them, and `tid` when `tenant_id` is set. A user can set any of them, `sub` included.

## By flow

### A single-page app or a mobile app

A public app: no secret, so it must use PKCE. It logs users in and can refresh tokens with `offline_access`.

```yaml
users:
  - username: alice
    claims: {name: Alice Perez, email: alice@example.com}
clients:
  - client_id: spa
    redirect_uris: [http://localhost:5173/callback]
```

The app asks for `openid profile offline_access`, plus a scope of the API it calls (`api://orders/access`) when it needs an access token for it.

### A backend for frontend

A confidential app: it redeems codes with its secret, in Basic auth or in the body. PKCE is optional, and a good idea anyway.

```yaml
users:
  - username: alice
clients:
  - client_id: bff
    client_secret: dev-secret
    redirect_uris: [http://localhost:8000/bff/callback]
```

If the BFF prefers the code in a POST to its callback, it sends `response_mode=form_post`.

### A service that signs with its own key

A confidential app without a secret: it authenticates with `private_key_jwt`, a JWT it signs with its own key. Register where it publishes its public keys, or the keys themselves.

```yaml
users:
  - username: alice
clients:
  - client_id: billing
    jwks_uri: http://localhost:9000/.well-known/jwks.json
  - client_id: batch
    jwks:
      keys:
        - kty: RSA
          kid: batch-1
          e: AQAB
          n: 0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw
```

The assertion needs the `client_id` as `iss` and `sub`, the token endpoint (`<issuer>/token`) or the issuer as `aud`, an `exp` and a `jti`, signed with RS256, PS256 or ES256. `scripts/qa.sh` builds one with `openssl`, and turns a PEM key into the `n` above.

### Service to service

An app calls an API as itself, without a user (`client_credentials`). Its token carries the app's `roles`, and its `aud` is the API that exposes the scope's resource.

```yaml
users:
  - username: alice
clients:
  - client_id: orders-api
    identifier_uris: [api://orders]
  - client_id: reports
    client_secret: dev-secret
    roles: [orders.read]
```

`reports` asks for `scope=api://orders/.default`, and gets a token with `aud: orders-api` and `roles: [orders.read]`.

### An API calling another API on behalf of the user (OBO)

The user's token reaches `orders-api`, which exchanges it for a token of the same user for `inventory-api`. `orders-api` authenticates with a workload identity token, so it has no secret.

```yaml
issuer: http://localhost:8080
users:
  - username: alice
clients:
  - client_id: web-app
    redirect_uris: [http://localhost:3000/callback]
  - client_id: orders-api
    identifier_uris: [api://orders]
    federated_credentials:
      # Percival is the platform here. In a cluster, this is the cluster's issuer and
      # the service account, e.g. system:serviceaccount:orders:api.
      - issuer: http://localhost:8080
        subject: k8s-orders
  - client_id: inventory-api
    identifier_uris: [api://inventory]
  - client_id: k8s-orders   # plays the service account that gets the workload token
    client_secret: platform-secret
```

1. `web-app` logs alice in with `scope=openid api://orders/access`. The access token's `aud` is `orders-api`.
2. `k8s-orders` asks for `client_credentials` with `scope=api://percival/token-exchange/.default`: that's the workload token.
3. `orders-api` posts to `/token` with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `requested_token_use=on_behalf_of`, alice's token as `assertion`, the workload token as `client_assertion` and `scope=api://inventory/.default`.

`scripts/qa.sh` runs exactly this. To use a real cluster's tokens instead, point the federated credential at the cluster's issuer and service account, and set `workload_identity.default_audience` to the audience the cluster puts in them.

## Standing in for a provider

None of these is a copy of the provider: Percival issues standard OIDC tokens, with the claims you give it. Each section says what your app will see differently.

### Microsoft Entra ID

Entra's issuer is `https://login.microsoftonline.com/<tenant-id>/v2.0`. Give Percival the same path, and the tenant as `tenant_id`.

```yaml
issuer: http://localhost:8080/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0
tenant_id: 72f988bf-86f1-41af-91ab-2d7cd011db47
subject_type: pairwise   # each app gets its own sub for a user, as in Entra
workload_identity:
  default_audience: api://AzureADTokenExchange   # what AKS workload identity tokens carry

users:
  - username: alice
    claims:
      oid: 4c1a7e9e-0f5b-4b0e-9d3a-2f6a1c8e7b10    # the user's object ID
      name: Alice Perez
      preferred_username: alice@contoso.com          # the UPN
      email: alice@contoso.com
      roles: [Orders.Admin]                          # app roles assigned to the user
      groups: [8e3c4f6a-1b2d-4e5f-9a7b-0c1d2e3f4a5b] # group object IDs
      employeeid: "12345"                            # an optional claim
  - username: bob
    password: bob
    claims:
      name: Bob Silva
      preferred_username: bob@contoso.com

clients:
  - client_id: 11111111-1111-1111-1111-111111111111   # the SPA
    redirect_uris: [http://localhost:5173/callback]
  - client_id: 22222222-2222-2222-2222-222222222222   # the orders API
    identifier_uris: [api://orders]
    client_secret: dev-secret
  - client_id: 33333333-3333-3333-3333-333333333333   # a daemon
    client_secret: dev-secret
    roles: [Orders.Read.All]
```

- **The app:** point the authority at `http://localhost:8080/72f988bf-86f1-41af-91ab-2d7cd011db47`, or the discovery URL at `http://localhost:8080/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0/.well-known/openid-configuration`. Generic OIDC libraries work as they are. MSAL validates authorities against Microsoft's list: turn off instance discovery or authority validation (the setting's name depends on the language), and check whether your version accepts `http`.
- **`sub`** is pairwise, as in Entra, thanks to `subject_type: pairwise`: each app gets its own `sub` for a user, and `oid` is the same everywhere. Identify users by `oid`, as Entra recommends.
- **Scopes and audiences** work like Entra's: `api://orders/access` gives a token with `aud: 22222222-...` and `scp: access`; `api://orders/.default` gives no `scp`.
- **OBO** takes the same request as Entra's, with a secret or a client assertion.

What your app sees differently:

- **`typ` header:** Percival's access tokens are `at+jwt` (RFC 9068); Entra's are `JWT`. Libraries rarely check it.
- **v2 tokens only:** no `appid`, `upn` or `unique_name` unless you add them as claims.
- **Errors** carry `error` and `error_description`, without Entra's `error_codes`, `trace_id` or `correlation_id`.
- **No consent, Conditional Access, group overage or `knownClientApplications`.** Every app gets the scopes it asks for.

### Google

Google's issuer is `https://accounts.google.com`, without a path. Its `sub` is a long number, and its id_tokens carry the profile and, for Workspace accounts, the domain in `hd`.

```yaml
issuer: http://localhost:8080

users:
  - username: alice
    claims:
      sub: "109876543210987654321"
      email: alice@example.com
      email_verified: true
      name: Alice Perez
      given_name: Alice
      family_name: Perez
      picture: https://i.pravatar.cc/150?u=alice
      hd: example.com          # only for Google Workspace accounts
      locale: en

clients:
  - client_id: 123456789012-abc123def456.apps.googleusercontent.com
    client_secret: GOCSPX-dev-secret
    redirect_uris: [http://localhost:3000/api/auth/callback/google]
```

- **The app:** use `http://localhost:8080` as the issuer, or its discovery URL. Ask for `openid email profile`.
- Google's access tokens are opaque; Percival's are JWTs. Apps that only send them to `/userinfo` don't notice.

What your app sees differently:

- Tokens also carry `oid`, `preferred_username` and `ver`, which Google doesn't send.
- Google has no OBO, and its service accounts use their own JWT grant, which Percival doesn't implement.

### Okta

An Okta custom authorization server has the issuer `https://<org>.okta.com/oauth2/<server>`, usually `default`. Percival can have the same path.

```yaml
issuer: http://localhost:8080/oauth2/default

users:
  - username: alice
    claims:
      sub: 00u1abcd2EFGH3ijk4x7          # the Okta user ID
      name: Alice Perez
      preferred_username: alice@example.com
      email: alice@example.com
      groups: [Everyone, Admins]          # when the server has a groups claim
      locale: en-US
      zoneinfo: America/Los_Angeles

clients:
  - client_id: 0oa1spa2abc3DEF4g5h6      # SPA
    redirect_uris: [http://localhost:8080/login/callback]
  - client_id: 0oa1web2abc3DEF4g5h6      # web app
    client_secret: dev-secret
    redirect_uris: [http://localhost:3000/authorization-code/callback]
  - client_id: 0oa1svc2abc3DEF4g5h6      # service with private_key_jwt, as Okta supports it
    jwks_uri: http://localhost:9000/.well-known/jwks.json
```

- **The app:** use `http://localhost:8080/oauth2/default` as the issuer. Okta's SDKs take it as they take Okta's.
- `private_key_jwt` works like Okta's: the public keys in `jwks` or `jwks_uri`, the token endpoint as `aud`.

What your app sees differently:

- **Audience.** An Okta server gives every access token the same `aud`, such as `api://default`, and its scopes have no resource (`orders.read`). Percival takes the audience from the scope: a scope without a resource gives a token for the app itself. To get `aud: api://default`, register an app with `identifier_uris: [api://default]` and ask for `api://default/orders.read`; then `scp` is `orders.read`.
- **`scp`** is a string separated by spaces; Okta sends an array.
- **The access token's `sub`** is the user ID, like the id_token's; Okta puts the login there. Okta's `uid` and `cid` aren't there: add `uid` as a claim if your API reads it.
- **Token Exchange** (RFC 8693), Okta's way to exchange tokens, isn't implemented.
