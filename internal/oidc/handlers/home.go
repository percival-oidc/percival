package handlers

import (
	"net/http"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
	"github.com/percival-oidc/percival/internal/oidc/ui"
)

type clientView struct {
	ID, Kind                     string
	RedirectURIs, IdentifierURIs []string
	Federated                    []string
}

// NewHomeHandler shows the issuer, the users and the registered apps.
func NewHomeHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		clients := make([]clientView, 0, len(p.Clients()))
		for _, c := range p.Clients() {
			var kinds []string
			if c.ClientSecret != "" {
				kinds = append(kinds, "secret")
			}
			if len(c.FederatedCredentials) > 0 {
				kinds = append(kinds, "workload identity")
			}
			if len(kinds) == 0 {
				kinds = append(kinds, "public")
			}
			v := clientView{
				ID: c.ClientID, Kind: strings.Join(kinds, " · "),
				RedirectURIs: c.RedirectURIs, IdentifierURIs: c.IdentifierURIs,
			}
			for _, fc := range c.FederatedCredentials {
				v.Federated = append(v.Federated, fc.Issuer+" → "+fc.Subject)
			}
			clients = append(clients, v)
		}
		ui.Render(w, http.StatusOK, "home.html", map[string]any{
			"Issuer":     p.Issuer(),
			"Permissive": p.Permissive(),
			"Users":      ui.UserViews(p),
			"Clients":    clients,
		})
	}
}
