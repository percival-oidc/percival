package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// clientCredentialsGrant issues an app token to a confidential client.
func clientCredentialsGrant(p *provider.Provider, r *http.Request) (*provider.TokenResponse, *provider.Error) {
	client, oerr := authenticate(p, r)
	if oerr != nil {
		return nil, oerr
	}
	if !client.Confidential {
		return nil, provider.ErrUnauthorizedClient(
			"client_credentials needs a confidential client (client_secret or workload identity)")
	}
	return p.IssueAppToken(client.Client, r.PostForm.Get("scope"))
}
