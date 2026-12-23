package handlers_test

import (
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func TestMetadataIdentity_IssuesServiceAccountIDToken(t *testing.T) {
	const subject = "123456789012345678901"
	ts := oidctest.NewServer(t, oidctest.Options{
		IssuerPath:       "/tenant/v2.0",
		SubjectType:      config.SubjectPairwise,
		MetadataIdentity: &config.MetadataIdentity{ServiceAccountID: subject},
	})
	const audience = "https://example.test/orders?key=a+b&mode=test"
	query := url.Values{"audience": {audience}, "format": {"full"}, "licenses": {"TRUE"}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/metadata/identity?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Metadata-Flavor") != "Google" ||
		resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected metadata response: %s %v", resp.Status, resp.Header)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := jose.Parse(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if jwt.Type() != jose.TypeJWT {
		t.Fatalf("unexpected JWT type: %q", jwt.Type())
	}
	claims := ts.Claims(t, string(body))
	oidctest.RequireClaim(t, claims, "iss", ts.Issuer)
	oidctest.RequireClaim(t, claims, "sub", subject)
	oidctest.RequireClaim(t, claims, "aud", audience)
	if err := jose.CheckTimes(claims, time.Now()); err != nil {
		t.Fatal(err)
	}
	iat, hasIssuedAt := jose.Int(claims["iat"])
	exp, hasExpiration := jose.Int(claims["exp"])
	if !hasIssuedAt || !hasExpiration || exp-iat != 3600 {
		t.Fatalf("unexpected ID token lifetime: iat=%v exp=%v", claims["iat"], claims["exp"])
	}
}

func TestMetadataIdentity_RejectsInvalidRequests(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{
		MetadataIdentity: &config.MetadataIdentity{ServiceAccountID: "123"},
	})
	disabled := oidctest.NewServer(t, oidctest.Options{})
	tests := []struct {
		name, method, baseURL, query, flavor string
		wantStatus                           int
	}{
		{"disabled", http.MethodGet, disabled.URL, "?audience=example", "Google", http.StatusNotFound},
		{"missing header", http.MethodGet, ts.URL, "?audience=example", "", http.StatusForbidden},
		{"missing audience", http.MethodGet, ts.URL, "", "Google", http.StatusBadRequest},
		{"wrong method", http.MethodPost, ts.URL, "?audience=example", "Google", http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tt.method, tt.baseURL+"/metadata/identity"+tt.query, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Metadata-Flavor", tt.flavor)
			resp, err := ts.Client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("want %d, got %d", tt.wantStatus, resp.StatusCode)
			}
		})
	}
}
