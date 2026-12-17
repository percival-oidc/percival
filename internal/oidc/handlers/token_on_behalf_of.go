package handlers

import (
	"net/http"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// onBehalfOfGrant implements OBO: the jwt-bearer grant (RFC 7523) with
// requested_token_use=on_behalf_of. An API (a confidential client) exchanges the user
// token it received for a token of the same user for a downstream API.
func onBehalfOfGrant(p *provider.Provider, r *http.Request) (*provider.TokenResponse, *provider.Error) {
	client, oerr := authenticate(p, r)
	if oerr != nil {
		return nil, oerr
	}
	if !client.Confidential {
		return nil, provider.ErrUnauthorizedClient(
			"OBO needs a confidential client (client_secret or workload identity)")
	}
	if r.PostForm.Get("requested_token_use") != "on_behalf_of" {
		return nil, provider.ErrInvalidRequest("requested_token_use must be on_behalf_of")
	}
	assertion, err := p.VerifyAccessToken(r.PostForm.Get("assertion"))
	if err != nil {
		return nil, provider.ErrInvalidGrant("invalid assertion: %v", err)
	}
	if provider.IsAppToken(assertion.Claims) {
		return nil, provider.ErrInvalidGrant("the assertion is an app token; OBO needs a user token")
	}
	if aud := jose.Audiences(assertion.Claims["aud"]); !client.AcceptsAudience(aud) {
		return nil, provider.ErrInvalidGrant("the assertion has aud %v: it is not meant for %s", aud, client.ClientID)
	}
	scopes := strings.Fields(r.PostForm.Get("scope"))
	if len(scopes) == 0 {
		return nil, provider.ErrInvalidRequest("missing scope")
	}
	return p.IssueUserTokens(provider.UserTokenRequest{
		ClientID: client.ClientID, Scopes: scopes, Claims: provider.StripProtocolClaims(assertion.Claims),
	})
}
