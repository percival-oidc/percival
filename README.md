# Percival

An OpenID Connect provider for **local development**. Any app that speaks standard OIDC can log users in against it instead of the real provider, and every user carries the claims you configure for it.

- A login screen with **username and password**, and the list of users below it to **pick one** with a click. Users without a password sign in with any, so you can also try a failed login. **Cancel** sends your app `access_denied`.
- Only **registered apps** can use it, with exact `redirect_uris`, like a real provider.
- Users with **custom claims** (`employee_id`, `roles`, anything), set in a YAML file.
- Authorization Code with **PKCE** (required for public apps), `response_mode=form_post` and `login_hint`, **refresh tokens** that rotate, and `client_credentials`.
- Confidential apps authenticate with a **`client_secret`** or with **`private_key_jwt`**, a JWT they sign with their own key.
- **On-Behalf-Of**: an API exchanges the user token it got for a token of the same user for a downstream API.
- **Workload identity**: apps authenticate with a JWT from another issuer (Kubernetes, GCP, GitHub…) instead of a `client_secret`.
- Discovery, JWKS, `/userinfo` and `/logout`.

It is one small Go binary (about 9 MB, about 15 MB of memory) whose only dependency is a YAML parser.

> It's a mock: passwords sit in plain text in the config, keys and tokens live in memory, and `/logout` redirects anywhere. Don't run it outside development.

## Getting started

Run it with Go 1.27 or later:

```bash
git clone https://github.com/percival-oidc/percival.git
cd percival
make run         # or: go run ./cmd
```

The provider listens on http://localhost:8080 with the users in `config.yaml`. Open it to see the issuer, the users and the registered apps. Point your app at `http://localhost:8080` as its issuer: it finds everything else through discovery.

Or with Docker, no Go needed, from the image each release publishes:

```bash
docker run --rm -p 8080:8080 -v "$PWD/config.yaml:/etc/percival/config.yaml:ro" ghcr.io/percival-oidc/percival
```

Pin a version (`ghcr.io/percival-oidc/percival:1.2.0`, or `:1.2` for its patches) rather than `latest` when others depend on it. To build the image from the source instead, run `make image`.

## The pieces

| | |
|---|---|
| Language | Go 1.27; [go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml) is the only dependency |
| HTTP | `net/http`, one file per endpoint |
| Tokens | Signed with RS256; client assertions verified in RS256, PS256 or ES256, all with `crypto/*` |
| Image | Distroless, non-root, built for amd64 and arm64 |

## Commands

Run `make help` for the full list.

| Command | What it does |
|---|---|
| `make run` | Run the provider |
| `make test` | Run the tests (with the race detector) |
| `make qa` | Run every flow end to end against the binary, with curl |
| `make coverage`, `make coverage-html` | See test coverage |
| `make lint`, `make fmt` | Check and format the code ([golangci-lint](https://golangci-lint.run), run with `go run`) |
| `make image` | Build the production image, `percival:latest` |

## Where things live

```
cmd/main.go              the entry point
internal/
  oidc/                  the provider
    routes.go            every endpoint, in one place
    handlers/            one file per endpoint (and per /token grant), with its tests
    provider/            users, apps, tokens, codes and refresh tokens
    jose/                signing and verifying JWTs
    ui/                  the login screen and the home page
    oidctest/            test helpers: the provider on a real server, login flows
  infrastructure/
    api/                 HTTP server, middleware, health checks
    config/              settings: environment variables and config.yaml
    logging/             the logger
docs/                    the guides below
scripts/qa.sh            end-to-end QA of every flow
config.yaml              users, apps and tokens
```

## Settings

The provider's settings (users, apps, tokens) live in a YAML file: `config.yaml` in the working directory, or the file `CONFIG_FILE` names. Without it Percival doesn't start. The production image ships the repo's `config.yaml` at `/etc/percival/config.yaml`; mount your own over it.

Only the HTTP service is configured with environment variables:

| Variable | Default | |
|---|---|---|
| `PORT` | `8080` | HTTP port, from 1 to 65535. Any other value stops startup |
| `LOG_LEVEL`, `LOG_FORMAT` | `info`, `json` | How much to log, and as `json` or `text` |
| `CONFIG_FILE` | `config.yaml` | The YAML file |

### config.yaml

```yaml
issuer: http://localhost:8080
tenant_id: 00000000-0000-0000-0000-000000000000
token_ttl: 1h
refresh_ttl: 24h
signing_key_file: signing-key.pem

workload_identity:
  default_audience: api://percival/token-exchange

permissive: false

users:
  - username: alice
    claims:
      name: Alice Perez
      preferred_username: alice@example.com
      employee_id: 12345
      roles: [admin]
  - username: bob
    password: bob
    claims:
      name: Bob Silva

clients:
  - client_id: web-app
    redirect_uris: [http://localhost:8000/callback]
  - client_id: orders-api
    identifier_uris: [api://orders]
    federated_credentials:
      - issuer: https://kubernetes.default.svc.cluster.local
        subject: system:serviceaccount:orders:api
  - client_id: reports
    client_secret: dev-secret
    roles: [orders.read]
  - client_id: batch
    jwks_uri: http://localhost:9000/.well-known/jwks.json
```

Only `users` is required. An unknown field stops startup, so a typo never goes unnoticed.

| Field | Default | |
|---|---|---|
| `issuer` | `http://localhost:$PORT` | The `iss` of every token. It can have a path, like `http://localhost:8080/tenant/v2.0`, and then every endpoint lives under it |
| `tenant_id` | not set | When set, tokens carry it as `tid` |
| `token_ttl` | `1h` | Lifetime of access and id tokens |
| `refresh_ttl` | `24h` | Lifetime of refresh tokens |
| `signing_key_file` | generated at startup | RSA key in PEM (PKCS#1 or PKCS#8), so signatures survive a restart. Relative to the YAML file |
| `workload_identity.default_audience` | `api://percival/token-exchange` | The audience workload identity tokens need when their federated credential sets no `audiences` |
| `subject_type` | `public` | `public`: a user has the same `sub` in every token. `pairwise`: each audience (the app in an id_token, the API in an access token) gets its own `sub` for the user, while `oid` stays the same |
| `permissive` | `false` | Also accept client_ids that aren't registered (below) |
| `users` | required | Who can log in (below) |
| `clients` | none | The registered apps (below) |

### Users

| Field | |
|---|---|
| `username` | Required, and unique |
| `password` | Optional. A user with a password must type it, and a wrong one fails the login. A user without one signs in with any password, or with a click in the user list |
| `claims` | Anything you want in the tokens |

`claims` go as they are into the id_token, the access token and `/userinfo`. The provider fills in the ones missing: `sub` (a UUID derived from the username, so it never changes), `oid` (same as `sub`), and `preferred_username` and `name` (the username).

### Registered apps

| Field | |
|---|---|
| `client_secret` | The app is confidential and authenticates with this secret (Basic auth or in the body) |
| `jwks_uri` or `jwks` | The app is confidential and authenticates with `private_key_jwt`: JWTs it signs with its own key (RS256, PS256 or ES256). `jwks_uri` is where it publishes its public keys; `jwks` holds them right in the YAML, as a JWK Set (`keys: [{kty: RSA, n: ..., e: AQAB}]`) |
| `federated_credentials` | Workload identity: the app authenticates with JWTs from that `issuer` and `subject`. `audiences` is optional and defaults to `workload_identity.default_audience` |
| `redirect_uris` | Where the app may get the user back after logging in. A request must use one of them exactly; an app without them can't log users in |
| `identifier_uris` | URIs of the API the app exposes. A token asked for `api://orders/...` gets this app's `client_id` as its `aud` |
| `roles` | Roles in this app's `client_credentials` tokens |

An app without any of `client_secret`, `jwks_uri`, `jwks` or `federated_credentials` is **public**: it can log users in and refresh tokens, but can't use OBO or `client_credentials`, and it must use PKCE when logging users in.

Any other `client_id` is rejected, like a real provider would. With `permissive: true`, client_ids that aren't registered are accepted too: they can log users in with any `redirect_uri`, and they are confidential with any `client_secret`. Registered apps keep their own settings. It's handy to try an app before registering it, or to play a platform that hands out workload identity tokens (see [Flows](docs/FLOWS.md)).

## Releases

Publishing a GitHub release whose tag is a version, like `v1.2.0`, runs `.github/workflows/release.yml`: it builds the image for amd64 and arm64 and pushes it to `ghcr.io/percival-oidc/percival` with the tags `1.2.0`, `1.2`, `1` and `latest`, plus a signed build provenance once the repository is public. A prerelease doesn't move `latest`, and a `v0.x` release doesn't get the major-only tag.

## Guides

- [Flows](docs/FLOWS.md): what each flow does, scopes and audiences, OBO and workload identity, what is standard
- [Examples](docs/EXAMPLES.md): configurations for common flows, and for standing in for Entra ID, Google or Okta
- [Testing](docs/TESTING.md): running and writing tests

## License

[MIT](LICENSE)
