// Package provider holds the state and rules of the OIDC provider: users, registered
// apps, token issuance, codes and refresh tokens. HTTP handlers only translate requests
// into these operations.
package provider

import (
	"crypto/sha1"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/jose"
)

// Protocol claims are not part of the user's identity and are set anew on every token.
var protocolClaims = map[string]bool{
	"iss": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true, "uti": true,
	"azp": true, "appid": true, "client_id": true, "scp": true, "nonce": true, "ver": true, "idtyp": true,
	"auth_time": true, "at_hash": true, "c_hash": true, "sid": true,
}

// Provider is the OIDC provider. Codes and refresh tokens live in memory.
type Provider struct {
	cfg     *config.ProviderConfig
	signer  *jose.Signer
	jwks    *jwksCache
	now     func() time.Time
	codes   map[string]*AuthCode
	refresh map[string]*RefreshGrant
	jtis    map[string]time.Time // client assertions already used, until they expire
	mu      sync.Mutex
}

// New creates the provider. cfg must already be validated (ProviderConfig.Validate).
func New(cfg *config.ProviderConfig, signer *jose.Signer) *Provider {
	return &Provider{
		cfg: cfg, signer: signer, jwks: newJWKSCache(), now: time.Now,
		codes: map[string]*AuthCode{}, refresh: map[string]*RefreshGrant{}, jtis: map[string]time.Time{},
	}
}

// Issuer is the iss of the tokens.
func (p *Provider) Issuer() string { return p.cfg.Issuer }

// BasePath is the issuer's path ("" when it has none). Routes are served under it.
func (p *Provider) BasePath() string {
	u, err := url.Parse(p.cfg.Issuer)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

// PublicJWK is the public key that verifies the provider's tokens.
func (p *Provider) PublicJWK() jose.JWK { return p.signer.PublicJWK() }

// Permissive reports whether client_ids that aren't registered are accepted too.
func (p *Provider) Permissive() bool { return p.cfg.Permissive }

// Users returns the configured users.
func (p *Provider) Users() []config.User { return p.cfg.Users }

// Clients returns the registered apps.
func (p *Provider) Clients() []config.Client { return p.cfg.Clients }

// Client is an app that may use the provider: a registered one, or in permissive mode
// any other client_id.
type Client struct {
	*config.Client
	// Registered is false for the client_ids permissive mode accepts without
	// registration. Those have no settings: any redirect_uri and any client_secret go.
	Registered bool
}

// Client looks up an app by client_id.
func (p *Provider) Client(id string) (Client, bool) {
	if id == "" {
		return Client{}, false
	}
	for i := range p.cfg.Clients {
		if p.cfg.Clients[i].ClientID == id {
			return Client{Client: &p.cfg.Clients[i], Registered: true}, true
		}
	}
	if p.cfg.Permissive {
		return Client{Client: &config.Client{ClientID: id}}, true
	}
	return Client{}, false
}

// AllowsRedirect reports whether the client may be sent back to target: one of its
// redirect_uris exactly, or any absolute http(s) URL for an unregistered client.
func (c Client) AllowsRedirect(target string) bool {
	if !c.Registered {
		return isHTTPURL(target)
	}
	return slices.Contains(c.RedirectURIs, target)
}

// AcceptsAudience reports whether one of the audiences is the client or an API it exposes.
func (c Client) AcceptsAudience(auds []string) bool {
	for _, a := range auds {
		if a == c.ClientID || slices.Contains(c.IdentifierURIs, a) {
			return true
		}
	}
	return false
}

// Sign-in failures. The login screen shows them to the person signing in, who can try
// again; they never reach the app.
var (
	ErrUnknownUser   = errors.New("unknown user")
	ErrWrongPassword = errors.New("wrong password")
)

// SignIn checks a user's password. A user without one signs in with any password, which
// is how the login screen signs them in with a click.
func (p *Provider) SignIn(username, password string) (*config.User, error) {
	u, ok := p.User(username)
	if !ok {
		return nil, ErrUnknownUser
	}
	if u.Password != "" && subtle.ConstantTimeCompare([]byte(password), []byte(u.Password)) != 1 {
		return nil, ErrWrongPassword
	}
	return u, nil
}

// User looks up a user by username.
func (p *Provider) User(username string) (*config.User, bool) {
	for i := range p.cfg.Users {
		if p.cfg.Users[i].Username == username {
			return &p.cfg.Users[i], true
		}
	}
	return nil, false
}

// IdentityClaims builds the user's claims: the configured ones plus any missing standard one.
func (p *Provider) IdentityClaims(u *config.User) map[string]any {
	c := map[string]any{}
	maps.Copy(c, u.Claims)
	setDefault(c, "sub", stableUUID(u.Username))
	setDefault(c, "oid", c["sub"])
	setDefault(c, "preferred_username", u.Username)
	setDefault(c, "name", u.Username)
	if p.cfg.TenantID != "" {
		setDefault(c, "tid", p.cfg.TenantID)
	}
	return StripProtocolClaims(c)
}

// VerifyAccessToken checks an access token issued by this provider: its type (at+jwt, so
// an id_token is not taken for one), signature, iss and lifetime.
func (p *Provider) VerifyAccessToken(tok string) (*jose.JWT, error) {
	t, err := jose.Parse(tok)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(t.Type(), jose.TypeAccessToken) {
		return nil, fmt.Errorf("typ %q is not an access token (%s)", t.Type(), jose.TypeAccessToken)
	}
	if err := t.Verify([]jose.JWK{p.signer.PublicJWK()}); err != nil {
		return nil, err
	}
	if iss := jose.String(t.Claims, "iss"); iss != p.cfg.Issuer {
		return nil, fmt.Errorf("iss %q is not this provider", iss)
	}
	if err := jose.CheckTimes(t.Claims, p.now()); err != nil {
		return nil, err
	}
	return t, nil
}

// IsAppToken reports whether the claims belong to an app token (client_credentials).
func IsAppToken(claims map[string]any) bool {
	return jose.String(claims, "idtyp") == "app"
}

// SubjectType is public or pairwise (OpenID Connect Core 8).
func (p *Provider) SubjectType() string { return p.cfg.SubjectType }

// subjectFor returns the sub of the user in a token for aud. A public sub is the same
// everywhere. A pairwise one is derived from the user's oid, which stays the same, and the
// audience, so each app sees its own sub for the user.
func (p *Provider) subjectFor(identity map[string]any, aud string) any {
	if p.cfg.SubjectType != config.SubjectPairwise || IsAppToken(identity) {
		return identity["sub"]
	}
	return stableUUID(fmt.Sprintf("pairwise %v %s", identity["oid"], aud))
}

// UserinfoClaims returns what /userinfo answers for an access token: the user's claims,
// with the sub the client got in its id_token (OpenID Connect Core 5.3.2).
func (p *Provider) UserinfoClaims(accessToken map[string]any) map[string]any {
	c := StripProtocolClaims(accessToken)
	c["sub"] = p.subjectFor(c, jose.String(accessToken, "azp"))
	return c
}

// StripProtocolClaims returns only the identity claims.
func StripProtocolClaims(claims map[string]any) map[string]any {
	out := make(map[string]any, len(claims))
	for k, v := range claims {
		if !protocolClaims[k] {
			out[k] = v
		}
	}
	return out
}

func setDefault(m map[string]any, k string, v any) {
	if _, ok := m[k]; !ok {
		m[k] = v
	}
}

// stableUUID derives a stable UUID (v5 format) from the username, for sub and oid.
func stableUUID(name string) string {
	h := sha1.Sum([]byte("percival/" + name))
	h[6] = (h[6] & 0x0f) | 0x50
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
