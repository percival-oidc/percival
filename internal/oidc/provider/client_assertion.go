package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/jose"
)

// verifyClientAssertion checks a client_assertion (RFC 7523). An assertion the client signs
// itself, with its client_id as iss, is private_key_jwt and is checked against the client's
// own keys. Any other comes from a workload identity platform and is checked against the
// client's federated credentials.
func (p *Provider) verifyClientAssertion(c *config.Client, assertion string) error {
	t, err := jose.Parse(assertion)
	if err != nil {
		return err
	}
	if jose.String(t.Claims, "iss") == c.ClientID {
		return p.verifyPrivateKeyJWT(c, t)
	}
	return p.verifyWorkloadAssertion(c, t)
}

// verifyPrivateKeyJWT checks a private_key_jwt assertion (OpenID Connect Core 9): signed with
// one of the client's keys, iss and sub are the client_id, aud is the issuer or the token
// endpoint, and its jti hasn't been used before.
func (p *Provider) verifyPrivateKeyJWT(c *config.Client, t *jose.JWT) error {
	keys, err := p.clientKeys(c)
	if err != nil {
		return err
	}
	if err := t.Verify(keys); err != nil {
		return err
	}
	if err := jose.CheckTimes(t.Claims, p.now()); err != nil {
		return err
	}
	if sub := jose.String(t.Claims, "sub"); sub != c.ClientID {
		return fmt.Errorf("sub must be the client_id %q, got %q", c.ClientID, sub)
	}
	aud := jose.Audiences(t.Claims["aud"])
	if !slices.Contains(aud, p.cfg.Issuer) && !slices.Contains(aud, p.cfg.Issuer+"/token") {
		return fmt.Errorf("aud %v must include the issuer or the token endpoint", aud)
	}
	jti := jose.String(t.Claims, "jti")
	if jti == "" {
		return errors.New("missing jti")
	}
	exp, _ := jose.Int(t.Claims["exp"]) //nolint:errcheck // CheckTimes already required it
	if !p.useJTI(c.ClientID+" "+jti, time.Unix(exp, 0).Add(jose.ClockLeeway)) {
		return errors.New("jti already used: an assertion works only once")
	}
	return nil
}

// clientKeys returns the public keys a client signs its assertions with.
func (p *Provider) clientKeys(c *config.Client) ([]jose.JWK, error) {
	switch {
	case c.JWKSURI != "":
		return p.jwks.keysAt(c.JWKSURI)
	case c.JWKS != nil:
		raw, err := json.Marshal(c.JWKS.Keys)
		if err != nil {
			return nil, err
		}
		var keys []jose.JWK
		if err := json.Unmarshal(raw, &keys); err != nil {
			return nil, fmt.Errorf("jwks of %s: %w", c.ClientID, err)
		}
		return keys, nil
	}
	return nil, fmt.Errorf("%s has no jwks or jwks_uri for private_key_jwt", c.ClientID)
}
