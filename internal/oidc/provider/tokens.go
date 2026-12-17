package provider

import (
	"crypto/rand"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/percival-oidc/percival/internal/oidc/jose"
)

var oidcScopes = map[string]bool{"openid": true, "profile": true, "email": true, "offline_access": true}

// TokenResponse is a successful /token response (RFC 6749, section 5.1).
type TokenResponse struct {
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
}

// UserTokenRequest describes the tokens to issue for a user.
type UserTokenRequest struct {
	Claims      map[string]any // the user's identity
	ClientID    string
	Nonce       string
	Scopes      []string
	WithIDToken bool
}

// IssueUserTokens issues the user's access token and, depending on the scopes, the
// id_token (openid) and a refresh token (offline_access).
func (p *Provider) IssueUserTokens(req UserTokenRequest) (*TokenResponse, *Error) {
	aud, scp, oerr := p.resolveResource(req.Scopes, req.ClientID)
	if oerr != nil {
		return nil, oerr
	}
	now := p.now()
	at := p.accessTokenClaims(req.Claims, aud, req.ClientID, now)
	if len(scp) > 0 {
		at["scp"] = strings.Join(scp, " ")
	}
	atTok, err := p.signer.Sign(jose.TypeAccessToken, at)
	if err != nil {
		return nil, errServer(err)
	}
	resp := &TokenResponse{
		TokenType: "Bearer", AccessToken: atTok,
		ExpiresIn: int(p.cfg.TokenTTL.Seconds()), Scope: strings.Join(req.Scopes, " "),
	}
	if req.WithIDToken && slices.Contains(req.Scopes, "openid") {
		id := p.claimsFor(req.Claims, req.ClientID, now)
		if req.Nonce != "" {
			id["nonce"] = req.Nonce
		}
		if resp.IDToken, err = p.signer.Sign(jose.TypeJWT, id); err != nil {
			return nil, errServer(err)
		}
	}
	if slices.Contains(req.Scopes, "offline_access") {
		resp.RefreshToken = p.newRefreshToken(RefreshGrant{
			ClientID: req.ClientID, Scopes: req.Scopes, Claims: req.Claims,
		})
	}
	return resp, nil
}

// IssueAppToken issues an app token (client_credentials) for the resource of a
// "<resource>/.default" scope.
func (p *Provider) IssueAppToken(c Client, scope string) (*TokenResponse, *Error) {
	resource, ok := strings.CutSuffix(scope, "/.default")
	if !ok || strings.Contains(scope, " ") {
		return nil, ErrInvalidScope("client_credentials needs a single <resource>/.default scope")
	}
	identity := map[string]any{"sub": c.ClientID, "oid": c.ClientID, "idtyp": "app"}
	if p.cfg.TenantID != "" {
		identity["tid"] = p.cfg.TenantID
	}
	claims := p.accessTokenClaims(identity, p.audienceFor(resource), c.ClientID, p.now())
	if len(c.Roles) > 0 {
		claims["roles"] = c.Roles
	}
	at, err := p.signer.Sign(jose.TypeAccessToken, claims)
	if err != nil {
		return nil, errServer(err)
	}
	return &TokenResponse{TokenType: "Bearer", AccessToken: at, ExpiresIn: int(p.cfg.TokenTTL.Seconds())}, nil
}

// resolveResource maps the scopes to the access token's audience: "api://orders/access"
// gives the aud of api://orders and scp "access". Without a resource scope the token is
// for the client itself.
func (p *Provider) resolveResource(scopes []string, clientID string) (string, []string, *Error) {
	resource := ""
	var scp []string
	for _, sc := range scopes {
		if oidcScopes[sc] {
			continue
		}
		res, perm := splitScope(sc)
		if res != "" {
			if resource != "" && resource != res {
				return "", nil, ErrInvalidScope("the scopes ask for more than one resource (%s and %s)", resource, res)
			}
			resource = res
		}
		if perm != "" && perm != ".default" {
			scp = append(scp, perm)
		}
	}
	if resource == "" {
		return clientID, scp, nil
	}
	return p.audienceFor(resource), scp, nil
}

func splitScope(sc string) (resource, perm string) {
	start := 0
	if i := strings.Index(sc, "://"); i >= 0 {
		start = i + 3
	}
	if i := strings.LastIndex(sc[start:], "/"); i >= 0 {
		return sc[:start+i], sc[start+i+1:]
	}
	if start > 0 {
		return sc, ""
	}
	return "", sc
}

// audienceFor returns the client_id of the app that exposes the resource, or the
// resource as is when no registered app exposes it.
func (p *Provider) audienceFor(resource string) string {
	for _, c := range p.cfg.Clients {
		if c.ClientID == resource || slices.Contains(c.IdentifierURIs, resource) {
			return c.ClientID
		}
	}
	return resource
}

// accessTokenClaims returns the claims of an access token for aud, issued to clientID. It
// carries the claims RFC 9068 asks for (client_id, jti) and their usual names elsewhere
// (azp, uti).
func (p *Provider) accessTokenClaims(identity map[string]any, aud, clientID string, now time.Time) map[string]any {
	c := p.claimsFor(identity, aud, now)
	id := rand.Text()
	c["client_id"], c["azp"] = clientID, clientID
	c["jti"], c["uti"] = id, id
	return c
}

func (p *Provider) claimsFor(identity map[string]any, aud string, now time.Time) map[string]any {
	c := make(map[string]any, len(identity)+8)
	maps.Copy(c, identity)
	c["sub"] = p.subjectFor(identity, aud)
	c["iss"] = p.cfg.Issuer
	c["aud"] = aud
	c["iat"] = now.Unix()
	c["nbf"] = now.Unix()
	c["exp"] = now.Add(p.cfg.TokenTTL).Unix()
	c["ver"] = "2.0"
	return c
}
