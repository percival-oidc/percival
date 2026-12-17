package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	EndSessionEndpoint                string   `json:"end_session_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgs      []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
}

// NewDiscoveryHandler serves /.well-known/openid-configuration (OpenID Connect Discovery).
func NewDiscoveryHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		iss := p.Issuer()
		writeJSON(w, http.StatusOK, discoveryDocument{
			Issuer:                 iss,
			AuthorizationEndpoint:  iss + "/authorize",
			TokenEndpoint:          iss + "/token",
			UserinfoEndpoint:       iss + "/userinfo",
			JWKSURI:                iss + "/jwks",
			EndSessionEndpoint:     iss + "/logout",
			ResponseTypesSupported: []string{"code"},
			ResponseModesSupported: []string{"query", "form_post"},
			GrantTypesSupported: []string{
				grantAuthorizationCode, grantRefreshToken, grantClientCredentials, grantJWTBearer,
			},
			SubjectTypesSupported:            []string{p.SubjectType()},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
			TokenEndpointAuthMethodsSupported: []string{
				"none", "client_secret_basic", "client_secret_post", "private_key_jwt",
			},
			TokenEndpointAuthSigningAlgs:  []string{"RS256", "PS256", "ES256"},
			CodeChallengeMethodsSupported: []string{"S256", "plain"},
			ScopesSupported:               []string{"openid", "profile", "email", "offline_access"},
			ClaimsSupported:               []string{"sub", "oid", "name", "preferred_username", "email", "tid"},
		})
	}
}
