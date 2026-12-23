// Package oidctest runs the whole provider on the real HTTP server and has helpers to go
// through the OIDC flows the way a client would.
package oidctest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/api/apitest"
	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc"
	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

// RedirectURI is the callback the tests use.
const RedirectURI = "http://localhost:8000/callback"

// Alice is the tests' default user, with a custom claim (employee_id).
var Alice = config.User{Username: "alice", Claims: map[string]any{
	"name": "Alice Perez", "preferred_username": "alice@example.com", "employee_id": 12345,
}}

// WebApp and OtherApp are public clients that log users in through RedirectURI. They are
// the registered apps unless Options.Clients says otherwise.
var (
	WebApp   = config.Client{ClientID: "web-app", RedirectURIs: []string{RedirectURI}}
	OtherApp = config.Client{ClientID: "other-app", RedirectURIs: []string{RedirectURI}}
)

// Options configures the test's provider.
type Options struct {
	// Clients gets the issuer, which federated credentials need. Default: WebApp and
	// OtherApp.
	Clients    func(issuer string) []config.Client
	IssuerPath string // e.g. "/tenant/v2.0"
	// WorkloadAudience is workload_identity.default_audience. Empty: the default.
	WorkloadAudience string
	MetadataIdentity *config.MetadataIdentity
	// SubjectType is subject_type: public (default) or pairwise.
	SubjectType string
	Users       []config.User
	Permissive  bool
}

// Server is the provider listening on a loopback port.
type Server struct {
	*apitest.Server
	// Issuer is the iss of the tokens: the server URL plus IssuerPath.
	Issuer string
}

// NewServer starts the provider with the given options.
func NewServer(t *testing.T, opts Options) *Server {
	t.Helper()
	ts := apitest.NewServer(t)
	cfg := &config.ProviderConfig{
		Issuer: ts.URL + opts.IssuerPath, Users: opts.Users,
		TokenTTL: time.Hour, RefreshTTL: 24 * time.Hour,
		WorkloadIdentity: config.WorkloadIdentity{DefaultAudience: opts.WorkloadAudience},
		MetadataIdentity: opts.MetadataIdentity,
		Permissive:       opts.Permissive,
		SubjectType:      opts.SubjectType,
		Clients:          []config.Client{WebApp, OtherApp},
	}
	if cfg.Users == nil {
		cfg.Users = []config.User{Alice}
	}
	if opts.Clients != nil {
		cfg.Clients = opts.Clients(cfg.Issuer)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid provider config: %v", err)
	}
	signer, err := jose.NewSigner("")
	if err != nil {
		t.Fatal(err)
	}
	oidc.RegisterHTTPRoutes(ts, provider.New(cfg, signer))
	return &Server{Server: ts, Issuer: cfg.Issuer}
}

// Login describes a login: which client asks, for which scopes and with which user.
type Login struct {
	ClientID string
	Scope    string
	Username string // default: alice
	Password string // for users that have one
	Verifier string // PKCE code_verifier (S256)
}

// AuthorizeQuery returns the /authorize parameters of the login (state "st-1", nonce "n-1").
func (l Login) AuthorizeQuery() url.Values {
	return url.Values{
		"client_id": {l.ClientID}, "redirect_uri": {RedirectURI}, "response_type": {"code"},
		"scope": {l.Scope}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {PKCEChallenge(l.Verifier)}, "code_challenge_method": {"S256"},
	}
}

// Authorize goes through /authorize like a browser (login screen, picking the user and,
// when Login has one, typing the password) and returns the code from the redirect.
func (s *Server) Authorize(t *testing.T, l Login) string {
	t.Helper()
	q := l.AuthorizeQuery()
	resp, err := s.Client.Get(s.Issuer + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login page: expected 200, got %d", resp.StatusCode)
	}
	q.Set("username", cmpOr(l.Username, "alice"))
	if l.Password != "" {
		q.Set("password", l.Password)
	}
	resp, err = s.Client.PostForm(s.Issuer+"/authorize", q)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("POST /authorize: expected 302, got %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Query().Get("state") != "st-1" || loc.Query().Get("code") == "" {
		t.Fatalf("unexpected redirect: %s", loc)
	}
	return loc.Query().Get("code")
}

// LoginTokens logs in and returns the /token response.
func (s *Server) LoginTokens(t *testing.T, l Login) map[string]any {
	t.Helper()
	code := s.Authorize(t, l)
	status, body := s.Token(t, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {l.ClientID}, "code": {code},
		"redirect_uri": {RedirectURI}, "code_verifier": {l.Verifier},
	})
	if status != http.StatusOK {
		t.Fatalf("token: expected 200, got %d %v", status, body)
	}
	return body
}

// Token posts to /token and returns the status and the JSON body.
func (s *Server) Token(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	return s.TokenBasic(t, form, "", "")
}

// TokenBasic is Token with the client authenticating with Basic auth (client_secret_basic),
// unless clientID is empty.
func (s *Server) TokenBasic(t *testing.T, form url.Values, clientID, secret string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.Issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "" {
		req.SetBasicAuth(clientID, secret)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("token response is not JSON: %v", err)
	}
	return resp.StatusCode, body
}

// Claims verifies the token's signature against /jwks, like a client, and returns its claims.
func (s *Server) Claims(t *testing.T, tok any) map[string]any {
	t.Helper()
	resp, err := s.Client.Get(s.Issuer + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	var set struct{ Keys []jose.JWK }
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	raw, ok := tok.(string)
	if !ok {
		t.Fatalf("expected a token, got %v", tok)
	}
	parsed, err := jose.Parse(raw)
	if err != nil {
		t.Fatalf("not a JWT: %v", err)
	}
	if err := parsed.Verify(set.Keys); err != nil {
		t.Fatalf("signature does not verify against /jwks: %v", err)
	}
	return parsed.Claims
}

// Type returns the typ header of a token.
func Type(t *testing.T, tok any) string {
	t.Helper()
	raw, ok := tok.(string)
	if !ok {
		t.Fatalf("expected a token, got %v", tok)
	}
	parsed, err := jose.Parse(raw)
	if err != nil {
		t.Fatalf("not a JWT: %v", err)
	}
	return parsed.Type()
}

// PostForm posts a form to path and returns the response with its body already read.
func (s *Server) PostForm(t *testing.T, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := s.Client.PostForm(s.Issuer+path, form)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// Get makes a GET and returns the response with its body already read.
func (s *Server) Get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := s.Client.Get(s.Issuer + path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// PKCEChallenge computes the S256 code_challenge of a verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return jose.B64.EncodeToString(sum[:])
}

// RequireClaim fails when the claim does not have the expected value (compared as text).
func RequireClaim(t *testing.T, claims map[string]any, key, want string) {
	t.Helper()
	if got := fmt.Sprint(claims[key]); got != want {
		t.Errorf("claim %s: got %q, want %q", key, got, want)
	}
}

// RequireError fails when the response is not the expected OAuth error.
func RequireError(t *testing.T, status int, body map[string]any, wantStatus int, wantError string) {
	t.Helper()
	if status != wantStatus || body["error"] != wantError {
		t.Fatalf("expected %d %s, got %d %v", wantStatus, wantError, status, body)
	}
}

// Contains fails when body does not contain every text.
func Contains(t *testing.T, body string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(body, text) {
			t.Errorf("expected the page to contain %q", text)
		}
	}
}

func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// closeBody closes a response body. Errors closing a read body change nothing in a test.
func closeBody(resp *http.Response) {
	resp.Body.Close() //nolint:errcheck,gosec // see above
}
