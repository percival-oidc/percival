# Testing

## Running tests

```bash
make test            # everything, with the race detector
make test-verbose    # same, showing each test
make coverage        # coverage of internal/, counting what every test package covers
make coverage-html   # writes coverage.html
make qa              # every flow end to end, against the binary
```

To run just one test:

```bash
go test -run TestOnBehalfOf ./internal/oidc/handlers/
```

## Test helpers

Helpers live in a `<package>test` package next to the code they help test, the way the standard library pairs `net/http` with `net/http/httptest`:

| Package | What it gives you |
|---|---|
| `infrastructure/api/apitest` | The real HTTP server on a loopback port |
| `oidc/oidctest` | The whole provider on that server, and helpers to log in, call `/token` and check tokens |

Only tests import them, so test code never ends up in the production build.

## Endpoint tests

Endpoint tests are black box. They start the real server on a local port and talk to it with a normal `*http.Client`, the way an OIDC client would: middleware, routing and handlers all run. Tests only know the HTTP contract, so you can refactor behind it freely.

Each endpoint has its file in `internal/oidc/handlers/` and its tests next to it. `/token` has one file per grant (`token_authorization_code.go`, `token_on_behalf_of.go`, ...), and so do its tests.

```go
func TestAuthorizationCode_IssuesTokensWithTheUserClaims(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})

	tok := ts.LoginTokens(t, oidctest.Login{
		ClientID: "web-app", Scope: "openid api://orders/access", Verifier: "v",
	})

	id := ts.Claims(t, tok["id_token"]) // verified against /jwks, like a client would
	oidctest.RequireClaim(t, id, "employee_id", "12345")
}
```

A few things worth knowing:

- **Failed tests show the traffic.** The client records every request and response and prints them only when a test fails.
- **The client doesn't follow redirects.** In OIDC the redirect is the answer, so tests read `Location` themselves.
- **Tokens are really verified.** `ts.Claims` fetches `/jwks` and checks the signature, so a test proves a client could use the token.
- **Registered apps get the issuer.** `Options.Clients` is a function of the issuer, because federated credentials name it. Without `Clients` the registered apps are `oidctest.WebApp` and `oidctest.OtherApp`, two public clients. `Options.Permissive` turns on permissive mode.
- **Workload identity needs a second issuer.** Start another `oidctest.NewServer` as the platform, and trust its issuer in a federated credential (see `token_on_behalf_of_test.go`).

## Good habits

- Name tests `Test<What>_<Scenario>`, like `TestRefreshToken_BelongsToTheClient`.
- Use table driven tests and `t.Run` when several cases share a shape.
- Use `t.Context()`, so anything a test starts stops with it.
- Aim for at least 80% coverage overall.

## End-to-end QA

`make qa` (`scripts/qa.sh`) builds the binary, starts it on port 18181 (`QA_PORT` changes it) with a `config.yaml` of its own, and goes through every flow with `curl`, `jq` and `openssl`, the way an app would: the login screen, PKCE, `form_post`, `login_hint`, refresh, confidential apps, `client_credentials`, `private_key_jwt` (signing the assertion with `openssl`), OBO and logout. It needs curl, jq, openssl and xxd, and runs on the bash 3.2 that macOS ships.

For OBO, Percival is its own workload identity platform: a `k8s-orders` client gets a `client_credentials` token with the default workload audience, and `orders-api` presents it as `client_assertion`, trusted through a federated credential whose issuer is Percival itself.

The Go tests check each endpoint in depth; the QA checks that the pieces work together in the real binary, with a real config file.

## CI

GitHub Actions runs golangci-lint, the tests, the end-to-end QA and the production image build on every pull request and on `main` (see `.github/workflows/ci.yml`). Publishing a release builds the image and pushes it to GitHub Container Registry (`.github/workflows/release.yml`). Running `make lint`, `make test` and `make qa` locally covers the same ground.
