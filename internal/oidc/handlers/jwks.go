package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// NewJWKSHandler serves the public keys that verify the tokens.
func NewJWKSHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string][]jose.JWK{"keys": {p.PublicJWK()}})
	}
}
