package api

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/infrastructure/api/health"
)

// RegisterInfraRoutes registers the routes no domain owns, such as health checks. The
// provider's routes are registered by oidc.RegisterHTTPRoutes.
func RegisterInfraRoutes(rootMux *http.ServeMux) {
	rootMux.HandleFunc("GET /livez", health.Livez)
	rootMux.HandleFunc("GET /readyz", health.Readyz)
}
