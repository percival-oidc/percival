package handlers_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func servicesClients(string) []config.Client {
	return []config.Client{
		{ClientID: "orders-api", IdentifierURIs: []string{"api://orders"}},
		{ClientID: "svc", ClientSecret: "s3cr3t", Roles: []string{"orders.read"}},
		{ClientID: "spa"},
	}
}

func TestClientCredentials_IssuesAnAppToken(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: servicesClients})
	status, tok := ts.Token(t, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"s3cr3t"},
		"scope": {"api://orders/.default"},
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d %v", status, tok)
	}
	if tok["id_token"] != nil || tok["refresh_token"] != nil {
		t.Error("an app token comes without id_token or refresh token")
	}
	at := ts.Claims(t, tok["access_token"])
	oidctest.RequireClaim(t, at, "aud", "orders-api") // orders-api exposes api://orders
	oidctest.RequireClaim(t, at, "sub", "svc")
	oidctest.RequireClaim(t, at, "azp", "svc")
	oidctest.RequireClaim(t, at, "idtyp", "app")
	oidctest.RequireClaim(t, at, "roles", "[orders.read]")
}

func TestClientCredentials_Rejections(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: servicesClients})
	tests := map[string]struct {
		form       url.Values
		wantError  string
		wantStatus int
	}{
		"public client": {
			url.Values{"client_id": {"spa"}, "scope": {"api://orders/.default"}},
			"unauthorized_client", http.StatusBadRequest,
		},
		"wrong secret": {
			url.Values{"client_id": {"svc"}, "client_secret": {"wrong"}, "scope": {"api://orders/.default"}},
			"invalid_client", http.StatusUnauthorized,
		},
		"unknown client": {
			url.Values{"client_id": {"nobody"}, "client_secret": {"x"}, "scope": {"api://orders/.default"}},
			"invalid_client", http.StatusUnauthorized,
		},
		"scope without .default": {
			url.Values{"client_id": {"svc"}, "client_secret": {"s3cr3t"}, "scope": {"api://orders/read"}},
			"invalid_scope", http.StatusBadRequest,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			tt.form.Set("grant_type", "client_credentials")
			status, body := ts.Token(t, tt.form)
			oidctest.RequireError(t, status, body, tt.wantStatus, tt.wantError)
		})
	}
}
