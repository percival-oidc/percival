package handlers_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

// batchJob is a client that signs its own client assertions (private_key_jwt).
type batchJob struct {
	key *jose.Signer
	ts  *oidctest.Server
}

func newSigner(t *testing.T) *jose.Signer {
	t.Helper()
	s, err := jose.NewSigner("")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// jwkSet is the client's public key as a JWK Set, the way config.yaml holds it.
func jwkSet(t *testing.T, s *jose.Signer) *config.JWKSet {
	t.Helper()
	raw, err := json.Marshal(s.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	var key map[string]string
	if err := json.Unmarshal(raw, &key); err != nil {
		t.Fatal(err)
	}
	return &config.JWKSet{Keys: []map[string]string{key}}
}

func newBatchJob(t *testing.T, client func(key *jose.Signer) config.Client) batchJob {
	t.Helper()
	key := newSigner(t)
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client {
		return []config.Client{
			{ClientID: "orders-api", IdentifierURIs: []string{"api://orders"}},
			client(key),
		}
	}})
	return batchJob{key: key, ts: ts}
}

// assertion signs the claims of a valid assertion, changed by edit, with signer.
func (b batchJob) assertion(t *testing.T, signer *jose.Signer, edit func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss": "batch", "sub": "batch", "aud": b.ts.Issuer + "/token",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "jti": rand.Text(),
	}
	if edit != nil {
		edit(claims)
	}
	tok, err := signer.Sign(jose.TypeJWT, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (b batchJob) token(t *testing.T, assertion string) (int, map[string]any) {
	t.Helper()
	return b.ts.Token(t, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"batch"}, "scope": {"api://orders/.default"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	})
}

func TestPrivateKeyJWT_AuthenticatesWithTheClientsKey(t *testing.T) {
	b := newBatchJob(t, func(key *jose.Signer) config.Client {
		return config.Client{ClientID: "batch", JWKS: jwkSet(t, key)}
	})

	status, tok := b.token(t, b.assertion(t, b.key, nil))
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d %v", status, tok)
	}
	at := b.ts.Claims(t, tok["access_token"])
	oidctest.RequireClaim(t, at, "sub", "batch")
	oidctest.RequireClaim(t, at, "aud", "orders-api")

	status, tok = b.token(t, b.assertion(t, b.key, func(c map[string]any) { c["aud"] = b.ts.Issuer }))
	if status != http.StatusOK {
		t.Fatalf("the issuer as aud: expected 200, got %d %v", status, tok)
	}
}

func TestPrivateKeyJWT_KeysFromJWKSURI(t *testing.T) {
	b := newBatchJob(t, func(key *jose.Signer) config.Client {
		jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JWK{key.PublicJWK()}}) //nolint:errcheck // test
		}))
		t.Cleanup(jwks.Close)
		return config.Client{ClientID: "batch", JWKSURI: jwks.URL}
	})

	if status, tok := b.token(t, b.assertion(t, b.key, nil)); status != http.StatusOK {
		t.Fatalf("expected 200, got %d %v", status, tok)
	}
}

func TestPrivateKeyJWT_AnAssertionWorksOnce(t *testing.T) {
	b := newBatchJob(t, func(key *jose.Signer) config.Client {
		return config.Client{ClientID: "batch", JWKS: jwkSet(t, key)}
	})
	assertion := b.assertion(t, b.key, nil)

	if status, _ := b.token(t, assertion); status != http.StatusOK {
		t.Fatalf("first use: expected 200, got %d", status)
	}
	status, body := b.token(t, assertion)
	oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
}

func TestPrivateKeyJWT_Rejections(t *testing.T) {
	other := newSigner(t)
	tests := map[string]struct {
		edit   func(map[string]any)
		signer *jose.Signer // default: the client's key
	}{
		"signed with another key": {signer: other},
		"aud is another server":   {edit: func(c map[string]any) { c["aud"] = "https://elsewhere/token" }},
		"sub is not the client":   {edit: func(c map[string]any) { c["sub"] = "someone" }},
		"expired":                 {edit: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		"without jti":             {edit: func(c map[string]any) { delete(c, "jti") }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			b := newBatchJob(t, func(key *jose.Signer) config.Client {
				return config.Client{ClientID: "batch", JWKS: jwkSet(t, key)}
			})
			signer := b.key
			if tt.signer != nil {
				signer = tt.signer
			}
			status, body := b.token(t, b.assertion(t, signer, tt.edit))
			oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
		})
	}
}

func TestPrivateKeyJWT_ClientWithoutKeys(t *testing.T) {
	b := newBatchJob(t, func(*jose.Signer) config.Client {
		return config.Client{ClientID: "batch", ClientSecret: "s3cr3t"}
	})
	status, body := b.token(t, b.assertion(t, b.key, nil))
	oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
}

// Clients that sign with a certificate often use PS256.
func TestPrivateKeyJWT_PS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := &config.JWKSet{Keys: []map[string]string{{
		"kty": "RSA", "n": jose.B64.EncodeToString(key.N.Bytes()),
		"e": jose.B64.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	b := newBatchJob(t, func(*jose.Signer) config.Client { return config.Client{ClientID: "batch", JWKS: jwks} })

	header, _ := json.Marshal(map[string]any{"alg": "PS256", "typ": "JWT"}) //nolint:errcheck // test
	payload, _ := json.Marshal(map[string]any{                              //nolint:errcheck // test
		"iss": "batch", "sub": "batch", "aud": b.ts.Issuer + "/token",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "jti": rand.Text(),
	})
	input := jose.B64.EncodeToString(header) + "." + jose.B64.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}

	if status, tok := b.token(t, input+"."+jose.B64.EncodeToString(sig)); status != http.StatusOK {
		t.Fatalf("expected 200, got %d %v", status, tok)
	}
}
