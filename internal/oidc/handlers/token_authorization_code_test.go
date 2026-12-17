package handlers_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func codeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"web-app"}, "code": {code},
		"redirect_uri": {oidctest.RedirectURI}, "code_verifier": {"v"},
	}
}

func TestAuthorizationCode_IssuesTokensWithTheUserClaims(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})

	tok := ts.LoginTokens(t, oidctest.Login{
		ClientID: "web-app", Scope: "openid profile api://orders/access", Verifier: "v",
	})

	id := ts.Claims(t, tok["id_token"])
	oidctest.RequireClaim(t, id, "iss", ts.Issuer)
	oidctest.RequireClaim(t, id, "aud", "web-app")
	oidctest.RequireClaim(t, id, "nonce", "n-1")
	oidctest.RequireClaim(t, id, "employee_id", "12345")
	oidctest.RequireClaim(t, id, "preferred_username", "alice@example.com")
	if id["sub"] == nil || id["oid"] != id["sub"] {
		t.Errorf("expected a sub and oid equal to sub, got %v / %v", id["sub"], id["oid"])
	}

	at := ts.Claims(t, tok["access_token"])
	oidctest.RequireClaim(t, at, "aud", "api://orders")
	oidctest.RequireClaim(t, at, "scp", "access")
	oidctest.RequireClaim(t, at, "azp", "web-app")
	oidctest.RequireClaim(t, at, "employee_id", "12345")

	if tok["refresh_token"] != nil {
		t.Error("without offline_access there must be no refresh token")
	}
	// RFC 9068: access tokens say what they are, so they can't be mistaken for id_tokens.
	if got := oidctest.Type(t, tok["access_token"]); got != "at+jwt" {
		t.Errorf("access token typ: got %q, want at+jwt", got)
	}
	if got := oidctest.Type(t, tok["id_token"]); got != "JWT" {
		t.Errorf("id_token typ: got %q, want JWT", got)
	}
	oidctest.RequireClaim(t, at, "client_id", "web-app")
	if at["jti"] == nil || at["jti"] != at["uti"] {
		t.Errorf("expected a jti equal to uti, got %v / %v", at["jti"], at["uti"])
	}
}

func TestAuthorizationCode_CodeIsSingleUse(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	code := ts.Authorize(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})

	status, _ := ts.Token(t, codeForm(code))
	if status != http.StatusOK {
		t.Fatalf("first use: expected 200, got %d", status)
	}
	status, body := ts.Token(t, codeForm(code))
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_grant")
}

func TestAuthorizationCode_RejectsInvalidRedemptions(t *testing.T) {
	tests := map[string]func(url.Values){
		"wrong PKCE verifier": func(f url.Values) { f.Set("code_verifier", "other") },
		"missing verifier":    func(f url.Values) { f.Del("code_verifier") },
		"other redirect_uri":  func(f url.Values) { f.Set("redirect_uri", "http://localhost:9999/cb") },
		"other client":        func(f url.Values) { f.Set("client_id", "other-app") },
		"unknown code":        func(f url.Values) { f.Set("code", "made-up") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			ts := oidctest.NewServer(t, oidctest.Options{})
			code := ts.Authorize(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})
			form := codeForm(code)
			mutate(form)
			status, body := ts.Token(t, form)
			oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestAuthorizationCode_RejectsScopesForTwoResources(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	code := ts.Authorize(t, oidctest.Login{
		ClientID: "web-app", Scope: "openid api://a/read api://b/read", Verifier: "v",
	})
	status, body := ts.Token(t, codeForm(code))
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_scope")
}

func TestAuthorizationCode_ConfidentialClientAuthenticates(t *testing.T) {
	bff := config.Client{ClientID: "bff", ClientSecret: "s3cr3t", RedirectURIs: []string{oidctest.RedirectURI}}
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client { return []config.Client{bff} }})
	tests := map[string]struct {
		bodySecret, basicID, basicSecret string
		wantStatus                       int
	}{
		"secret in Basic auth": {basicID: "bff", basicSecret: "s3cr3t", wantStatus: http.StatusOK},
		"secret in the body":   {bodySecret: "s3cr3t", wantStatus: http.StatusOK},
		"wrong secret":         {basicID: "bff", basicSecret: "nope", wantStatus: http.StatusUnauthorized},
		"no secret":            {wantStatus: http.StatusUnauthorized},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			code := ts.Authorize(t, oidctest.Login{ClientID: "bff", Scope: "openid", Verifier: "v"})
			form := codeForm(code)
			form.Set("client_id", "bff")
			if tt.bodySecret != "" {
				form.Set("client_secret", tt.bodySecret)
			}
			status, body := ts.TokenBasic(t, form, tt.basicID, tt.basicSecret)
			if tt.wantStatus == http.StatusOK {
				if status != http.StatusOK || body["id_token"] == nil {
					t.Fatalf("expected tokens, got %d %v", status, body)
				}
				return
			}
			oidctest.RequireError(t, status, body, tt.wantStatus, "invalid_client")
		})
	}
}

// With subject_type: pairwise, each audience gets its own sub for the user, and oid stays.
func TestAuthorizationCode_PairwiseSubjects(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{SubjectType: "pairwise"})
	login := func(client string) (id, at map[string]any) {
		tok := ts.LoginTokens(t, oidctest.Login{ClientID: client, Scope: "openid api://orders/access", Verifier: "v"})
		return ts.Claims(t, tok["id_token"]), ts.Claims(t, tok["access_token"])
	}
	webID, webAT := login("web-app")
	webID2, otherAT := login("web-app")
	otherID, _ := login("other-app")

	if webID["sub"] != webID2["sub"] {
		t.Error("the same app must always get the same sub")
	}
	if webID["sub"] == otherID["sub"] {
		t.Error("two apps must get different subs")
	}
	if webID["sub"] == webAT["sub"] {
		t.Error("the API (the access token's audience) must get its own sub")
	}
	if webAT["sub"] != otherAT["sub"] {
		t.Error("the same API must always get the same sub")
	}
	if webID["oid"] != otherID["oid"] || webID["oid"] != webAT["oid"] {
		t.Error("oid must be the same everywhere")
	}
}
