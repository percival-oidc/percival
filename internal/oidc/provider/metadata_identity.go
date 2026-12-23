package provider

import "github.com/percival-oidc/percival/internal/oidc/jose"

// MetadataIdentityEnabled reports whether a test service account is attached.
func (p *Provider) MetadataIdentityEnabled() bool { return p.cfg.MetadataIdentity != nil }

// IssueMetadataIdentity signs an ID token for the attached service account.
func (p *Provider) IssueMetadataIdentity(audience string) (string, error) {
	id := p.cfg.MetadataIdentity.ServiceAccountID
	now := p.now()
	return p.signer.Sign(jose.TypeJWT, map[string]any{
		"iss": p.Issuer(),
		"sub": id,
		"azp": id,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(p.cfg.TokenTTL).Unix(),
	})
}
