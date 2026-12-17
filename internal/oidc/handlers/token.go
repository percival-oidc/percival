package handlers

import (
	"net/http"
	"net/url"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

const (
	grantAuthorizationCode = "authorization_code"
	grantRefreshToken      = "refresh_token"
	grantClientCredentials = "client_credentials"
	grantJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// NewTokenHandler serves /token. Each grant lives in its own token_<grant>.go file.
func NewTokenHandler(p *provider.Provider) http.HandlerFunc {
	grants := map[string]func(*provider.Provider, *http.Request) (*provider.TokenResponse, *provider.Error){
		grantAuthorizationCode: authorizationCodeGrant,
		grantRefreshToken:      refreshTokenGrant,
		grantClientCredentials: clientCredentialsGrant,
		grantJWTBearer:         onBehalfOfGrant,
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeError(w, provider.ErrInvalidRequest("%v", err))
			return
		}
		grantType := r.PostForm.Get("grant_type")
		grant, ok := grants[grantType]
		if !ok {
			writeError(w, provider.ErrUnsupportedGrantType("unsupported grant_type: %q", grantType))
			return
		}
		resp, oerr := grant(p, r)
		if oerr != nil {
			writeError(w, oerr)
			return
		}
		writeTokens(w, resp)
	}
}

// clientCredentialsFrom reads the client authentication: Basic auth (client_secret_basic),
// the body (client_secret_post) or a client_assertion (workload identity).
func clientCredentialsFrom(r *http.Request) (provider.ClientCredentials, *provider.Error) {
	cred := provider.ClientCredentials{
		ClientID:      r.PostForm.Get("client_id"),
		ClientSecret:  r.PostForm.Get("client_secret"),
		AssertionType: r.PostForm.Get("client_assertion_type"),
		Assertion:     r.PostForm.Get("client_assertion"),
	}
	if id, secret, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(id)         //nolint:errcheck // left as is when not escaped
		secret, _ = url.QueryUnescape(secret) //nolint:errcheck // same
		if cred.ClientID != "" && cred.ClientID != id {
			return cred, provider.ErrInvalidRequest("client_id in the body differs from Basic auth")
		}
		cred.ClientID, cred.ClientSecret = id, secret
	}
	return cred, nil
}

// clientAuth is the client making the /token request.
type clientAuth struct {
	provider.Client
	Confidential bool // authenticated with a secret or workload identity
}

// authenticate authenticates the client of a /token request.
func authenticate(p *provider.Provider, r *http.Request) (*clientAuth, *provider.Error) {
	cred, oerr := clientCredentialsFrom(r)
	if oerr != nil {
		return nil, oerr
	}
	c, confidential, oerr := p.AuthenticateClient(cred)
	if oerr != nil {
		return nil, oerr
	}
	return &clientAuth{Client: c, Confidential: confidential}, nil
}
