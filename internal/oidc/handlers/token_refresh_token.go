package handlers

import (
	"net/http"
	"slices"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// refreshTokenGrant redeems a refresh token for new tokens. Refresh tokens rotate: each
// works only once. With scope it can ask for a token for another resource.
func refreshTokenGrant(p *provider.Provider, r *http.Request) (*provider.TokenResponse, *provider.Error) {
	client, oerr := authenticate(p, r)
	if oerr != nil {
		return nil, oerr
	}
	grant, ok := p.RedeemRefreshToken(r.PostForm.Get("refresh_token"))
	if !ok || grant.ClientID != client.ClientID {
		return nil, provider.ErrInvalidGrant("refresh_token invalid, expired or already used")
	}
	scopes := grant.Scopes
	if requested := strings.Fields(r.PostForm.Get("scope")); len(requested) > 0 {
		scopes = requested
		if !slices.Contains(scopes, "offline_access") {
			scopes = append(scopes, "offline_access")
		}
	}
	return p.IssueUserTokens(provider.UserTokenRequest{
		ClientID: client.ClientID, Scopes: scopes, Claims: grant.Claims, WithIDToken: true,
	})
}
