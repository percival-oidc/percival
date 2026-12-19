package handlers_test

import (
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestAssets_ServesTheFontsAndTheFavicon(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{IssuerPath: "/tenant"})

	for path, contentType := range map[string]string{
		"/assets/castle.svg":                      "image/svg+xml",
		"/assets/fonts/figtree.woff2":             "font/woff2",
		"/assets/fonts/bricolage-grotesque.woff2": "font/woff2",
		"/assets/fonts/jetbrains-mono.woff2":      "font/woff2",
	} {
		resp, body := ts.Get(t, path)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != contentType || len(body) == 0 {
			t.Errorf("%s: expected %s, got %d %q", path, contentType, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	if resp, _ := ts.Get(t, "/assets/missing.png"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing asset: expected 404, got %d", resp.StatusCode)
	}
}
