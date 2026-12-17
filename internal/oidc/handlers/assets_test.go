package handlers_test

import (
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestAssets_ServesTheBackdrop(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{IssuerPath: "/tenant"})

	resp, body := ts.Get(t, "/assets/avalon.jpg")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/jpeg" || len(body) == 0 {
		t.Fatalf("expected a JPEG, got %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp, _ := ts.Get(t, "/assets/missing.png"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing asset: expected 404, got %d", resp.StatusCode)
	}
}
