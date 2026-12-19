package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/provider"
	"github.com/percival-oidc/percival/internal/oidc/ui"
)

type clientView struct {
	ID                           string
	Kinds                        []clientKind
	RedirectURIs, IdentifierURIs []string
	Federated                    []string
}

// clientKind is how a client authenticates, with the color of its label.
type clientKind struct{ Label, Tone string }

// NewHomeHandler shows the issuer, the users and the registered apps.
func NewHomeHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		clients := make([]clientView, 0, len(p.Clients()))
		for _, c := range p.Clients() {
			var kinds []clientKind
			if c.ClientSecret != "" {
				kinds = append(kinds, clientKind{"client_secret", "rose"})
			}
			if c.JWKSURI != "" || c.JWKS != nil {
				kinds = append(kinds, clientKind{"private_key_jwt", "rose"})
			}
			if len(c.FederatedCredentials) > 0 {
				kinds = append(kinds, clientKind{"workload identity", "lavender"})
			}
			if len(kinds) == 0 {
				kinds = append(kinds, clientKind{"public · PKCE", "sage"})
			}
			v := clientView{
				ID: c.ClientID, Kinds: kinds,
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
