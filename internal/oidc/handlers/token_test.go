package handlers_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestToken_RejectsUnsupportedGrant(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	status, body := ts.Token(t, url.Values{"grant_type": {"password"}, "client_id": {"web-app"}})
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "unsupported_grant_type")
}

func TestToken_AuthenticatesWithBasicAuth(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client {
		return []config.Client{{ClientID: "svc", ClientSecret: "s3cr3t"}}
	}})
	post := func(secret string) int {
		status, _ := ts.TokenBasic(t, url.Values{
			"grant_type": {"client_credentials"}, "scope": {"api://orders/.default"},
		}, "svc", secret)
		return status
	}
	if got := post("s3cr3t"); got != http.StatusOK {
		t.Errorf("valid secret: got %d, want 200", got)
	}
	if got := post("wrong"); got != http.StatusUnauthorized {
		t.Errorf("wrong secret: got %d, want 401", got)
	}
}

func TestToken_RejectsUnregisteredClients(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	status, body := ts.Token(t, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"unregistered"}, "client_secret": {"x"},
		"scope": {"api://orders/.default"},
	})
	oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
}

// In permissive mode an unregistered client_id is a public client, or a confidential one
// with any client_secret. Registered clients keep their secret.
func TestToken_PermissiveMode(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Permissive: true, Clients: func(string) []config.Client {
		return []config.Client{{ClientID: "svc", ClientSecret: "s3cr3t"}}
	}})
	form := func(id, secret string) url.Values {
		return url.Values{
			"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret},
			"scope": {"api://orders/.default"},
		}
	}
	if status, body := ts.Token(t, form("unregistered", "anything")); status != http.StatusOK {
		t.Errorf("unregistered client: expected 200, got %d %v", status, body)
	}
	status, body := ts.Token(t, form("svc", "wrong"))
	oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
}
