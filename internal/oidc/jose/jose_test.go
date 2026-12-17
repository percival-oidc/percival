package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestSigner_SignAndVerify(t *testing.T) {
	s, err := NewSigner("")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Sign(TypeJWT, map[string]any{"sub": "alice", "employee_id": 12345})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify([]JWK{s.PublicJWK()}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if employee_id, _ := Int(parsed.Claims["employee_id"]); employee_id != 12345 {
		t.Errorf("employee_id: got %v", parsed.Claims["employee_id"])
	}

	other, _ := NewSigner("")
	if err := parsed.Verify([]JWK{other.PublicJWK()}); err == nil {
		t.Error("a token must not verify with another key")
	}
}

func TestNewSigner_FromPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"PKCS#1": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
		"PKCS#8": {Type: "PRIVATE KEY", Bytes: pkcs8},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := NewSigner(string(pem.EncodeToMemory(block)))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := NewSigner(string(pem.EncodeToMemory(block)))
			if a.PublicJWK() != b.PublicJWK() {
				t.Error("the same PEM must give the same key")
			}
		})
	}
	if _, err := NewSigner("not pem"); err == nil {
		t.Error("expected an error for invalid PEM")
	}
}

// External workload identity issuers (GitHub or GKE, for example) may sign with ES256.
func TestVerify_ES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "ec"})
	payload, _ := json.Marshal(map[string]any{"sub": "workload"})
	input := B64.EncodeToString(header) + "." + B64.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	r, sv, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])

	parsed, err := Parse(input + "." + B64.EncodeToString(sig))
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	pub := JWK{Kty: "EC", Crv: "P-256", Kid: "ec", X: B64.EncodeToString(point[1:33]), Y: B64.EncodeToString(point[33:])}
	if err := parsed.Verify([]JWK{pub}); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestCheckTimes(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tests := []struct {
		claims  map[string]any
		name    string
		wantErr bool
	}{
		{name: "valid", claims: map[string]any{"exp": now.Add(time.Hour).Unix()}},
		{name: "within leeway", claims: map[string]any{"exp": now.Add(-30 * time.Second).Unix()}},
		{name: "expired", claims: map[string]any{"exp": now.Add(-time.Hour).Unix()}, wantErr: true},
		{name: "missing exp", claims: map[string]any{}, wantErr: true},
		{
			name:    "not yet valid",
			claims:  map[string]any{"exp": now.Add(time.Hour).Unix(), "nbf": now.Add(10 * time.Minute).Unix()},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := CheckTimes(tt.claims, now); (err != nil) != tt.wantErr {
				t.Errorf("got %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAudiences(t *testing.T) {
	if got := Audiences("a"); len(got) != 1 || got[0] != "a" {
		t.Errorf("string aud: %v", got)
	}
	if got := Audiences([]any{"a", "b"}); len(got) != 2 {
		t.Errorf("array aud: %v", got)
	}
}

// Clients that sign their assertions with a certificate often use PS256.
func TestVerify_PS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{"alg": "PS256", "typ": "JWT"})
	payload, _ := json.Marshal(map[string]any{"sub": "client"})
	input := B64.EncodeToString(header) + "." + B64.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	jwk := JWK{
		Kty: "RSA", N: B64.EncodeToString(key.N.Bytes()), E: B64.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}

	parsed, err := Parse(input + "." + B64.EncodeToString(sig))
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify([]JWK{jwk}); err != nil {
		t.Fatalf("PS256 signature should verify: %v", err)
	}
	parsed.Header["alg"] = "RS256"
	if err := parsed.Verify([]JWK{jwk}); err == nil {
		t.Error("a PSS signature must not verify as RS256")
	}
}

func TestType(t *testing.T) {
	for typ, want := range map[string]string{"at+jwt": "at+jwt", "application/at+jwt": "at+jwt", "JWT": "JWT", "": ""} {
		if got := (&JWT{Header: map[string]any{"typ": typ}}).Type(); got != want {
			t.Errorf("typ %q: got %q, want %q", typ, got, want)
		}
	}
}
