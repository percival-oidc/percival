package handlers_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func refreshForm(rt any) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {"web-app"}, "refresh_token": {fmt.Sprint(rt)}}
}

func TestRefreshToken_ReturnsNewTokensAndRotates(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid offline_access", Verifier: "v"})
	if tok["refresh_token"] == nil {
		t.Fatal("offline_access must return a refresh token")
	}

	status, refreshed := ts.Token(t, refreshForm(tok["refresh_token"]))
	if status != http.StatusOK {
		t.Fatalf("refresh: expected 200, got %d %v", status, refreshed)
	}
	if refreshed["refresh_token"] == tok["refresh_token"] {
		t.Error("the refresh token must rotate")
	}
	oidctest.RequireClaim(t, ts.Claims(t, refreshed["id_token"]), "employee_id", "12345")

	status, body := ts.Token(t, refreshForm(tok["refresh_token"]))
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_grant")
}

func TestRefreshToken_CanAskForAnotherResource(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid offline_access", Verifier: "v"})

	form := refreshForm(tok["refresh_token"])
	form.Set("scope", "api://downstream/read")
	status, refreshed := ts.Token(t, form)
	if status != http.StatusOK {
		t.Fatalf("refresh: expected 200, got %d %v", status, refreshed)
	}
	oidctest.RequireClaim(t, ts.Claims(t, refreshed["access_token"]), "aud", "api://downstream")
	if refreshed["refresh_token"] == nil {
		t.Error("the refresh must keep offline_access")
	}
}

func TestRefreshToken_BelongsToTheClient(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid offline_access", Verifier: "v"})

	form := refreshForm(tok["refresh_token"])
	form.Set("client_id", "other-app")
	status, body := ts.Token(t, form)
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_grant")
}
