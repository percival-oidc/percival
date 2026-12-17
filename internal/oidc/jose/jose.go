// Package jose signs JWTs (RS256) and verifies them (RS256, PS256 and ES256) with the
// standard library.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// B64 is the unpadded base64url encoding of JWT and PKCE.
var B64 = base64.RawURLEncoding

// ClockLeeway is the clock skew tolerated when checking exp and nbf.
const ClockLeeway = 60 * time.Second

// JWK is a public key in JSON Web Key format.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// PublicKey decodes the key (RSA or EC P-256).
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := B64.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		e, err := B64.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported curve: %q", k.Crv)
		}
		x, err := B64.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		y, err := B64.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("invalid P-256 coordinates")
		}
		// Uncompressed point: 0x04 || X || Y.
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	}
	return nil, fmt.Errorf("unsupported kty: %q", k.Kty)
}

// Signer signs tokens with an RSA key (RS256).
type Signer struct {
	key *rsa.PrivateKey
	kid string
}

// NewSigner uses the PEM key (PKCS#1 or PKCS#8) when given, or generates a new one.
func NewSigner(pemData string) (*Signer, error) {
	key, err := loadKey(pemData)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(key.N.Bytes())
	return &Signer{key: key, kid: B64.EncodeToString(sum[:])[:16]}, nil
}

func loadKey(pemData string) (*rsa.PrivateKey, error) {
	if strings.TrimSpace(pemData) == "" {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("the signing key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the signing key must be RSA")
	}
	return k, nil
}

// PublicJWK returns the public key to publish in the JWKS.
func (s *Signer) PublicJWK() JWK {
	return JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: s.kid,
		N: B64.EncodeToString(s.key.N.Bytes()),
		E: B64.EncodeToString(big.NewInt(int64(s.key.E)).Bytes()),
	}
}

// Token types for the typ header.
const (
	TypeJWT         = "JWT"
	TypeAccessToken = "at+jwt" // JWT access tokens (RFC 9068)
)

// Sign signs the claims as an RS256 JWT whose typ header is typ.
func (s *Signer) Sign(typ string, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]any{"alg": "RS256", "typ": typ, "kid": s.kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := B64.EncodeToString(header) + "." + B64.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + B64.EncodeToString(sig), nil
}

// JWT is a decoded token, not verified yet.
type JWT struct {
	Header map[string]any
	Claims map[string]any
	input  []byte
	sig    []byte
}

// Parse decodes a JWT without verifying its signature.
func Parse(tok string) (*JWT, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	t := &JWT{input: []byte(parts[0] + "." + parts[1])}
	for i, dst := range []*map[string]any{&t.Header, &t.Claims} {
		raw, err := B64.DecodeString(parts[i])
		if err != nil {
			return nil, fmt.Errorf("malformed JWT: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber() // keeps large integers (employee_id, etc.) exact instead of float64
		if err := dec.Decode(dst); err != nil {
			return nil, fmt.Errorf("malformed JWT: %w", err)
		}
	}
	sig, err := B64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("malformed JWT: %w", err)
	}
	t.sig = sig
	return t, nil
}

// Type returns the typ header, without the optional "application/" prefix (RFC 7515 4.1.9).
func (t *JWT) Type() string {
	typ := String(t.Header, "typ")
	if len(typ) > len("application/") && strings.EqualFold(typ[:len("application/")], "application/") {
		typ = typ[len("application/"):]
	}
	return typ
}

// Verify checks the signature against the keys, filtering by kid when there is one.
func (t *JWT) Verify(keys []JWK) error {
	alg := String(t.Header, "alg")
	kid := String(t.Header, "kid")
	for _, k := range keys {
		if kid != "" && k.Kid != "" && k.Kid != kid {
			continue
		}
		pub, err := k.PublicKey()
		if err != nil {
			continue
		}
		if verifySignature(alg, pub, t.input, t.sig) == nil {
			return nil
		}
	}
	return errors.New("invalid signature or unknown key")
}

func verifySignature(alg string, pub crypto.PublicKey, input, sig []byte) error {
	sum := sha256.Sum256(input)
	switch alg {
	case "RS256":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("the key is not RSA")
		}
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig)
	case "PS256":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("the key is not RSA")
		}
		// RFC 7518 3.5: the salt is as long as the hash.
		return rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return errors.New("invalid ES256 signature")
		}
		if !ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	}
	return fmt.Errorf("unsupported alg: %q", alg)
}

// CheckTimes checks exp (required) and nbf (when present), within ClockLeeway.
func CheckTimes(claims map[string]any, now time.Time) error {
	exp, ok := Int(claims["exp"])
	if !ok {
		return errors.New("missing exp")
	}
	if now.After(time.Unix(exp, 0).Add(ClockLeeway)) {
		return errors.New("token expired")
	}
	if nbf, ok := Int(claims["nbf"]); ok && now.Add(ClockLeeway).Before(time.Unix(nbf, 0)) {
		return errors.New("token not valid yet (nbf)")
	}
	return nil
}

// Int reads a numeric claim.
func Int(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		f, err := n.Float64()
		return int64(f), err == nil
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

// Audiences normalizes the aud claim, which can be a string or an array.
func Audiences(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []any:
		out := make([]string, 0, len(a))
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// String reads a string claim ("" when missing or not a string).
func String(claims map[string]any, key string) string {
	if s, ok := claims[key].(string); ok {
		return s
	}
	return ""
}
