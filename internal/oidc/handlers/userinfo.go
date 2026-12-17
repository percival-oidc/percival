package handlers

import (
	"net/http"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// NewUserinfoHandler returns the claims of the access token's user (OpenID Connect Core 5.3).
func NewUserinfoHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			unauthorized(w)
			return
		}
		t, err := p.VerifyAccessToken(tok)
		if err != nil || provider.IsAppToken(t.Claims) {
			unauthorized(w)
			return
		}
		writeJSON(w, http.StatusOK, p.UserinfoClaims(t.Claims))
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}
