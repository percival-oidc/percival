package handlers_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestDiscovery_PublishesEndpointsUnderTheIssuer(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})

	resp, body := ts.Get(t, "/.well-known/openid-configuration")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	oidctest.RequireClaim(t, doc, "issuer", ts.Issuer)
	oidctest.RequireClaim(t, doc, "token_endpoint", ts.Issuer+"/token")
	oidctest.RequireClaim(t, doc, "jwks_uri", ts.Issuer+"/jwks")
	oidctest.RequireClaim(t, doc, "end_session_endpoint", ts.Issuer+"/logout")
}

func TestDiscovery_IssuerWithPath(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{IssuerPath: "/tenant/v2.0"})

	resp, body := ts.Get(t, "/.well-known/openid-configuration")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	oidctest.Contains(t, body, `"issuer":"`+ts.URL+`/tenant/v2.0"`)

	// The whole login works under the issuer's path too.
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})
	oidctest.RequireClaim(t, ts.Claims(t, tok["id_token"]), "iss", ts.Issuer)
}

func TestDiscovery_SubjectType(t *testing.T) {
	for _, subjectType := range []string{"public", "pairwise"} {
		ts := oidctest.NewServer(t, oidctest.Options{SubjectType: subjectType})
		_, body := ts.Get(t, "/.well-known/openid-configuration")
		oidctest.Contains(t, body, `"subject_types_supported":["`+subjectType+`"]`, `"PS256"`)
	}
}
