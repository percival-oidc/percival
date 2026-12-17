package oidc

import (
	"github.com/percival-oidc/percival/internal/infrastructure/api"
	"github.com/percival-oidc/percival/internal/oidc/handlers"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// RegisterHTTPRoutes registers the provider's endpoints under the issuer's path, so an
// issuer like http://localhost:8080/tenant/v2.0 serves /tenant/v2.0/...
func RegisterHTTPRoutes(srv api.RouterProvider, p *provider.Provider) {
	mux := srv.Router()
	base := p.BasePath()

	mux.HandleFunc("GET "+base+"/{$}", handlers.NewHomeHandler(p))
	mux.HandleFunc("GET "+base+"/.well-known/openid-configuration", handlers.NewDiscoveryHandler(p))
	mux.HandleFunc("GET "+base+"/jwks", handlers.NewJWKSHandler(p))
	mux.HandleFunc("GET "+base+"/authorize", handlers.NewAuthorizeHandler(p))
	mux.HandleFunc("POST "+base+"/authorize", handlers.NewAuthorizeSubmitHandler(p))
	mux.HandleFunc("POST "+base+"/token", handlers.NewTokenHandler(p))
	mux.HandleFunc("GET "+base+"/userinfo", handlers.NewUserinfoHandler(p))
	mux.HandleFunc("POST "+base+"/userinfo", handlers.NewUserinfoHandler(p))
	mux.HandleFunc("GET "+base+"/logout", handlers.NewLogoutHandler())
	mux.Handle("GET "+base+"/assets/", handlers.NewAssetsHandler(base+"/assets/"))
}
