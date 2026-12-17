package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/jose"
)

const jwksCacheTTL = 10 * time.Minute

// jwksCache keeps public keys fetched from elsewhere: those of workload identity issuers
// (Kubernetes, GCP, GitHub...), found through their discovery, and those clients publish at
// their jwks_uri for private_key_jwt.
type jwksCache struct {
	entries map[string]cachedJWKS
	client  *http.Client
	mu      sync.Mutex
}

type cachedJWKS struct {
	fetched time.Time
	keys    []jose.JWK
}

func newJWKSCache() *jwksCache {
	return &jwksCache{entries: map[string]cachedJWKS{}, client: &http.Client{Timeout: 5 * time.Second}}
}

// issuerKeys returns the keys of an issuer, from the jwks_uri of its discovery document.
func (c *jwksCache) issuerKeys(issuer string) ([]jose.JWK, error) {
	return c.cached("issuer "+issuer, func() ([]jose.JWK, error) {
		var disc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := c.getJSON(issuer+"/.well-known/openid-configuration", &disc); err != nil {
			return nil, fmt.Errorf("discovery of %s: %w", issuer, err)
		}
		if disc.JWKSURI == "" {
			return nil, fmt.Errorf("discovery of %s has no jwks_uri", issuer)
		}
		return c.fetch(disc.JWKSURI)
	})
}

// keysAt returns the keys published at jwksURI.
func (c *jwksCache) keysAt(jwksURI string) ([]jose.JWK, error) {
	return c.cached(jwksURI, func() ([]jose.JWK, error) { return c.fetch(jwksURI) })
}

func (c *jwksCache) cached(key string, load func() ([]jose.JWK, error)) ([]jose.JWK, error) {
	c.mu.Lock()
	e, ok := c.entries[key]
	c.mu.Unlock()
	if ok && time.Since(e.fetched) < jwksCacheTTL {
		return e.keys, nil
	}
	keys, err := load()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.entries[key] = cachedJWKS{keys: keys, fetched: time.Now()}
	c.mu.Unlock()
	return keys, nil
}

func (c *jwksCache) fetch(jwksURI string) ([]jose.JWK, error) {
	var set struct {
		Keys []jose.JWK `json:"keys"`
	}
	if err := c.getJSON(jwksURI, &set); err != nil {
		return nil, fmt.Errorf("jwks at %s: %w", jwksURI, err)
	}
	return set.Keys, nil
}

func (c *jwksCache) getJSON(target string, dst any) error {
	resp, err := c.client.Get(target)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // read-only body
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, target)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

// verifyWorkloadAssertion checks a workload identity client_assertion: the JWT must be
// signed by an issuer the client trusts (federated credential), with the same sub and
// one of the expected audiences.
func (p *Provider) verifyWorkloadAssertion(c *config.Client, t *jose.JWT) error {
	iss := jose.String(t.Claims, "iss") // compared exactly, as RFC 7519 and OIDC ask
	var candidates []config.FederatedCredential
	for _, fc := range c.FederatedCredentials {
		if fc.Issuer == iss {
			candidates = append(candidates, fc)
		}
	}
	if len(candidates) == 0 {
		return fmt.Errorf("%s has no federated credential for issuer %q", c.ClientID, iss)
	}

	keys := []jose.JWK{p.signer.PublicJWK()}
	if iss != p.cfg.Issuer {
		var err error
		if keys, err = p.jwks.issuerKeys(iss); err != nil {
			return err
		}
	}
	if err := t.Verify(keys); err != nil {
		return err
	}
	if err := jose.CheckTimes(t.Claims, p.now()); err != nil {
		return err
	}

	sub := jose.String(t.Claims, "sub")
	aud := jose.Audiences(t.Claims["aud"])
	for _, fc := range candidates {
		if fc.Subject != sub {
			continue
		}
		want := fc.Audiences
		if len(want) == 0 {
			want = []string{p.cfg.WorkloadIdentity.DefaultAudience}
		}
		if slices.ContainsFunc(aud, func(a string) bool { return slices.Contains(want, a) }) {
			return nil
		}
		return fmt.Errorf("aud %v includes none of %v", aud, want)
	}
	return fmt.Errorf("sub %q matches no federated credential of %s", sub, c.ClientID)
}

func isHTTPURL(target string) bool {
	u, err := url.Parse(target)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
