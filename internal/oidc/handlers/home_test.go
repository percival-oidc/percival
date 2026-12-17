package handlers_test

import (
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestHome_ShowsUsersAndClients(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client {
		return []config.Client{
			oidctest.WebApp,
			{ClientID: "orders-api", FederatedCredentials: []config.FederatedCredential{
				{Issuer: "https://k8s.test", Subject: "system:serviceaccount:orders:api"},
			}},
		}
	}})

	resp, body := ts.Get(t, "/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	oidctest.Contains(t, body, ts.Issuer, "Alice Perez", "web-app", "public", "workload identity", "https://k8s.test")
}

func TestHome_MarksUsersWithAPassword(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Users: []config.User{{Username: "bob", Password: "x"}}})
	_, body := ts.Get(t, "/")
	oidctest.Contains(t, body, "password")
}

func TestHome_ExplainsPermissiveMode(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Permissive: true})
	_, body := ts.Get(t, "/")
	oidctest.Contains(t, body, "Permissive mode", "web-app")
}

func TestHome_WarnsWhenNoAppIsRegistered(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client { return nil }})
	_, body := ts.Get(t, "/")
	oidctest.Contains(t, body, "No apps are registered")
}
