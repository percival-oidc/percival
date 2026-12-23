package handlers

import (
	"io"
	"net/http"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// NewMetadataIdentityHandler serves the attached service account's ID token.
func NewMetadataIdentityHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		w.Header().Set("Cache-Control", "no-store")
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "Metadata-Flavor: Google is required", http.StatusForbidden)
			return
		}
		// The optional format and licenses parameters control VM claims on Google Cloud.
		// This endpoint always returns the standard service account claims.
		audience := r.URL.Query().Get("audience")
		if strings.TrimSpace(audience) == "" {
			http.Error(w, "audience is required", http.StatusBadRequest)
			return
		}
		token, err := p.IssueMetadataIdentity(audience)
		if err != nil {
			http.Error(w, "could not issue identity token", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, token) //nolint:errcheck // response already committed
	}
}
