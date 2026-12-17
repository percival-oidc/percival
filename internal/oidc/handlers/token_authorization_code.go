package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// authorizationCodeGrant redeems the code from /authorize for tokens, checking PKCE.
func authorizationCodeGrant(p *provider.Provider, r *http.Request) (*provider.TokenResponse, *provider.Error) {
	client, oerr := authenticate(p, r)
	if oerr != nil {
		return nil, oerr
	}
	code, ok := p.RedeemCode(r.PostForm.Get("code"))
	switch {
	case !ok:
		return nil, provider.ErrInvalidGrant("code invalid, expired or already used")
	case code.ClientID != client.ClientID:
		return nil, provider.ErrInvalidGrant("the code was issued to another client")
	case r.PostForm.Get("redirect_uri") != code.RedirectURI:
		return nil, provider.ErrInvalidGrant("redirect_uri differs from the one sent to /authorize")
	case !code.VerifyPKCE(r.PostForm.Get("code_verifier")):
		return nil, provider.ErrInvalidGrant("code_verifier missing or not matching code_challenge (PKCE)")
	}
	return p.IssueUserTokens(provider.UserTokenRequest{
		ClientID: client.ClientID, Scopes: code.Scopes, Claims: code.Claims, Nonce: code.Nonce, WithIDToken: true,
	})
}
