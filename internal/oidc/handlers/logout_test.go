package handlers_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestLogout_RedirectsWithState(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	q := url.Values{"post_logout_redirect_uri": {"http://localhost:8000/"}, "state": {"bye"}}

	resp, _ := ts.Get(t, "/logout?"+q.Encode())
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "http://localhost:8000/?state=bye" {
		t.Errorf("location: got %q", got)
	}
}

func TestLogout_WithoutRedirectShowsAPage(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	resp, body := ts.Get(t, "/logout")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	oidctest.Contains(t, body, "Signed out")
}
