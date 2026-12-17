package handlers_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestJWKS_PublishesOneRSAKey(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})

	resp, body := ts.Get(t, "/jwks")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kty, Alg, Kid, N, E string }
	}
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kty != "RSA" || set.Keys[0].Alg != "RS256" || set.Keys[0].Kid == "" {
		t.Fatalf("unexpected key set: %s", body)
	}
}
