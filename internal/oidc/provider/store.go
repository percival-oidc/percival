package provider

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"maps"
	"time"

	"github.com/percival-oidc/percival/internal/oidc/jose"
)

const codeTTL = 5 * time.Minute

// AuthCode is what /authorize remembers until the client redeems the code at /token.
type AuthCode struct {
	expires             time.Time
	Claims              map[string]any
	ClientID            string
	RedirectURI         string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Scopes              []string
}

// VerifyPKCE compares the code_verifier with the code_challenge (RFC 7636). Without a
// challenge there is nothing to check.
func (c *AuthCode) VerifyPKCE(verifier string) bool {
	if c.CodeChallenge == "" {
		return true
	}
	if verifier == "" {
		return false
	}
	if c.CodeChallengeMethod == "S256" {
		sum := sha256.Sum256([]byte(verifier))
		verifier = jose.B64.EncodeToString(sum[:])
	}
	return subtle.ConstantTimeCompare([]byte(verifier), []byte(c.CodeChallenge)) == 1
}

// RefreshGrant is what is remembered about a refresh token.
type RefreshGrant struct {
	expires  time.Time
	Claims   map[string]any
	ClientID string
	Scopes   []string
}

// NewCode stores the code and returns it.
func (p *Provider) NewCode(c AuthCode) string {
	code := rand.Text()
	c.expires = p.now().Add(codeTTL)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()
	p.codes[code] = &c
	return code
}

// RedeemCode returns the code and deletes it: a code works only once.
func (p *Provider) RedeemCode(code string) (*AuthCode, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.codes[code]
	delete(p.codes, code)
	if !ok || p.now().After(c.expires) {
		return nil, false
	}
	return c, true
}

func (p *Provider) newRefreshToken(g RefreshGrant) string {
	rt := rand.Text()
	g.expires = p.now().Add(p.cfg.RefreshTTL)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()
	p.refresh[rt] = &g
	return rt
}

// RedeemRefreshToken returns the grant and deletes it: each refresh token works only once
// (rotation).
func (p *Provider) RedeemRefreshToken(rt string) (*RefreshGrant, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.refresh[rt]
	delete(p.refresh, rt)
	if !ok || p.now().After(g.expires) {
		return nil, false
	}
	return g, true
}

// useJTI records the jti of a client assertion and reports whether it was new: an assertion
// works only once. It is remembered until it expires, after which it can't be used anyway.
func (p *Provider) useJTI(jti string, expires time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked()
	if _, used := p.jtis[jti]; used {
		return false
	}
	p.jtis[jti] = expires
	return true
}

// sweepLocked drops expired codes, refresh tokens and assertion jtis. p.mu must be held.
func (p *Provider) sweepLocked() {
	now := p.now()
	maps.DeleteFunc(p.codes, func(_ string, c *AuthCode) bool { return now.After(c.expires) })
	maps.DeleteFunc(p.refresh, func(_ string, g *RefreshGrant) bool { return now.After(g.expires) })
	maps.DeleteFunc(p.jtis, func(_ string, exp time.Time) bool { return now.After(exp) })
}
