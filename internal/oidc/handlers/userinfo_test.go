package handlers_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func userinfo(t *testing.T, ts *oidctest.Server, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, ts.Issuer+"/userinfo", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestUserinfo_ReturnsTheUserClaims(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})

	status, info := userinfo(t, ts, fmt.Sprint(tok["access_token"]))
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	oidctest.RequireClaim(t, info, "employee_id", "12345")
	oidctest.RequireClaim(t, info, "name", "Alice Perez")
	if _, ok := info["aud"]; ok {
		t.Error("userinfo must not include protocol claims")
	}
}

func TestUserinfo_RequiresAValidToken(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	idToken := fmt.Sprint(ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})["id_token"])
	for name, token := range map[string]string{"no token": "", "invalid token": "a.b.c", "an id_token": idToken} {
		t.Run(name, func(t *testing.T) {
			if status, _ := userinfo(t, ts, token); status != http.StatusUnauthorized {
				t.Errorf("expected 401, got %d", status)
			}
		})
	}
}

// OpenID Connect Core 5.3.2: userinfo's sub is the one in the client's id_token, also when
// the access token was for an API with its own pairwise sub.
func TestUserinfo_SubMatchesTheIDToken(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{SubjectType: "pairwise"})
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid api://orders/access", Verifier: "v"})

	status, body := userinfo(t, ts, fmt.Sprint(tok["access_token"]))
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	if want := ts.Claims(t, tok["id_token"])["sub"]; body["sub"] != want {
		t.Errorf("userinfo sub %v, want the id_token's %v", body["sub"], want)
	}
}
