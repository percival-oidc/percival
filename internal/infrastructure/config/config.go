package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config holds the settings of the HTTP service. What the provider issues, and to whom,
// lives in the YAML file at ConfigFile (see ProviderConfig).
type Config struct {
	LogLevel   string
	LogFormat  string
	ConfigFile string // empty: DefaultConfigFile
	Port       int
}

const (
	defaultPort = 8080
	minPort     = 1
	maxPort     = 65535
)

// parsePort reads PORT: unset or empty means the default, and anything that is not a
// number from 1 to 65535 is an error. Falling back silently would move the server to
// another port while the logs report a clean start.
func parsePort(value string) (int, error) {
	if value == "" {
		return defaultPort, nil
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < minPort || port > maxPort {
		return 0, fmt.Errorf("invalid PORT %q: must be a number from %d to %d", value, minPort, maxPort)
	}
	return port, nil
}

// LoadConfig loads the service settings from environment variables. The provider settings
// come from a YAML file instead (LoadProviderConfig).
func LoadConfig() (*Config, error) {
	port, err := parsePort(os.Getenv("PORT"))
	if err != nil {
		return nil, err
	}
	return &Config{
		Port:       port,
		LogLevel:   envOr("LOG_LEVEL", "info"),
		LogFormat:  envOr("LOG_FORMAT", "json"),
		ConfigFile: os.Getenv("CONFIG_FILE"),
	}, nil
}

// DefaultConfigFile is the provider settings file read when CONFIG_FILE is not set.
const DefaultConfigFile = "config.yaml"

// DefaultWorkloadAudience is the audience workload identity tokens must have when neither
// the federated credential nor workload_identity.default_audience set one.
const DefaultWorkloadAudience = "api://percival/token-exchange"

// User is a user who can log in. Claims go as they are into the id_token, the access
// token and /userinfo, next to the standard ones the provider fills in.
type User struct {
	Claims   map[string]any `yaml:"claims"`
	Username string         `yaml:"username"`
	Password string         `yaml:"password"` // empty: the user signs in with a click
}

// FederatedCredential enables workload identity: the client authenticates with a JWT from
// another issuer (Kubernetes, GCP, GitHub...) whose iss, sub and aud match these values.
type FederatedCredential struct {
	Issuer    string   `yaml:"issuer"`
	Subject   string   `yaml:"subject"`
	Audiences []string `yaml:"audiences"` // empty: WorkloadIdentity.DefaultAudience
}

// Client is a client registered with the provider.
type Client struct {
	// JWKS and JWKSURI hold the public keys of a client that authenticates with
	// private_key_jwt: the keys themselves, or where it publishes them.
	JWKS                 *JWKSet               `yaml:"jwks"`
	ClientID             string                `yaml:"client_id"`
	ClientSecret         string                `yaml:"client_secret"`
	JWKSURI              string                `yaml:"jwks_uri"`
	RedirectURIs         []string              `yaml:"redirect_uris"`   // exact matches; empty: can't log users in
	IdentifierURIs       []string              `yaml:"identifier_uris"` // URIs of the API it exposes
	FederatedCredentials []FederatedCredential `yaml:"federated_credentials"`
	Roles                []string              `yaml:"roles"` // roles in client_credentials tokens
}

// JWKSet is a JSON Web Key Set (RFC 7517) written in YAML: keys with kty, n, e, crv, x, y...
type JWKSet struct {
	Keys []map[string]string `yaml:"keys"`
}

// Confidential reports whether the client has a credential: a secret, its own keys
// (private_key_jwt) or a workload identity.
func (c *Client) Confidential() bool {
	return c.ClientSecret != "" || c.JWKSURI != "" || c.JWKS != nil || len(c.FederatedCredentials) > 0
}

// WorkloadIdentity holds the settings shared by every federated credential.
type WorkloadIdentity struct {
	DefaultAudience string `yaml:"default_audience"`
}

// MetadataIdentity configures the test service account attached to the metadata endpoint.
type MetadataIdentity struct {
	ServiceAccountID string `yaml:"service_account_id"`
}

// Subject types (OpenID Connect Core 8).
const (
	SubjectPublic   = "public"
	SubjectPairwise = "pairwise"
)

// ProviderConfig holds what the provider issues and to whom, as read from the YAML file.
type ProviderConfig struct {
	Issuer         string `yaml:"issuer"`
	TenantID       string `yaml:"tenant_id"`
	SigningKeyFile string `yaml:"signing_key_file"` // relative to the YAML file
	SigningKeyPEM  string `yaml:"-"`
	// SubjectType is public (a user has the same sub everywhere) or pairwise (each
	// audience gets its own sub for the user).
	SubjectType      string            `yaml:"subject_type"`
	WorkloadIdentity WorkloadIdentity  `yaml:"workload_identity"`
	MetadataIdentity *MetadataIdentity `yaml:"metadata_identity"`
	Users            []User            `yaml:"users"`
	Clients          []Client          `yaml:"clients"`
	// Permissive also accepts client_ids that aren't registered (see README).
	Permissive bool          `yaml:"permissive"`
	TokenTTL   time.Duration `yaml:"token_ttl"`
	RefreshTTL time.Duration `yaml:"refresh_ttl"`
}

// LoadProviderConfig reads the provider settings from the YAML file at path
// (DefaultConfigFile when empty). port builds the default issuer.
func LoadProviderConfig(path string, port int) (*ProviderConfig, error) {
	if path == "" {
		path = DefaultConfigFile
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the config file: %w", err)
	}
	cfg := &ProviderConfig{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true) // a typo in the settings must fail, not be ignored
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.SigningKeyFile != "" {
		keyPath := cfg.SigningKeyFile
		if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(filepath.Dir(path), keyPath)
		}
		pem, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("%s: signing_key_file: %w", path, err)
		}
		cfg.SigningKeyPEM = string(pem)
	}
	if cfg.Issuer == "" {
		cfg.Issuer = fmt.Sprintf("http://localhost:%d", port)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Validate fills in the defaults and checks the settings.
func (c *ProviderConfig) Validate() error {
	c.Issuer = strings.TrimSuffix(c.Issuer, "/")
	if c.TokenTTL == 0 {
		c.TokenTTL = time.Hour
	}
	if c.RefreshTTL == 0 {
		c.RefreshTTL = 24 * time.Hour
	}
	if c.TokenTTL < 0 || c.RefreshTTL < 0 {
		return errors.New("token_ttl and refresh_ttl must be positive")
	}
	if c.WorkloadIdentity.DefaultAudience == "" {
		c.WorkloadIdentity.DefaultAudience = DefaultWorkloadAudience
	}
	if c.MetadataIdentity != nil {
		id := c.MetadataIdentity.ServiceAccountID
		if id == "" || strings.Trim(id, "0123456789") != "" {
			return errors.New("metadata_identity.service_account_id must contain only digits")
		}
	}
	switch c.SubjectType {
	case "":
		c.SubjectType = SubjectPublic
	case SubjectPublic, SubjectPairwise:
	default:
		return fmt.Errorf("subject_type must be %s or %s, not %q", SubjectPublic, SubjectPairwise, c.SubjectType)
	}
	if err := c.validateUsers(); err != nil {
		return err
	}
	return c.validateClients()
}

func (c *ProviderConfig) validateUsers() error {
	if len(c.Users) == 0 {
		return errors.New("users: there must be at least one user")
	}
	seen := map[string]bool{}
	for _, u := range c.Users {
		if u.Username == "" {
			return errors.New("users: a user has no username")
		}
		if seen[u.Username] {
			return fmt.Errorf("users: duplicated username %q", u.Username)
		}
		seen[u.Username] = true
	}
	return nil
}

func (c *ProviderConfig) validateClients() error {
	seen := map[string]bool{}
	for _, cl := range c.Clients {
		if cl.ClientID == "" {
			return errors.New("clients: a client has no client_id")
		}
		if seen[cl.ClientID] {
			return fmt.Errorf("clients: duplicated client_id %q", cl.ClientID)
		}
		seen[cl.ClientID] = true
		if err := cl.validate(); err != nil {
			return fmt.Errorf("clients: %s %w", cl.ClientID, err)
		}
	}
	return nil
}

func (c *Client) validate() error {
	for _, uri := range c.RedirectURIs {
		if !isHTTPURL(uri) {
			return fmt.Errorf("has a redirect_uri that is not an absolute http(s) URL: %q", uri)
		}
	}
	for _, fc := range c.FederatedCredentials {
		if fc.Issuer == "" || fc.Subject == "" {
			return errors.New("has a federated credential without issuer or subject")
		}
	}
	switch {
	case c.JWKSURI != "" && c.JWKS != nil:
		return errors.New("has both jwks_uri and jwks: use one")
	case c.JWKSURI != "" && !isHTTPURL(c.JWKSURI):
		return fmt.Errorf("has a jwks_uri that is not an absolute http(s) URL: %q", c.JWKSURI)
	case c.JWKS != nil && len(c.JWKS.Keys) == 0:
		return errors.New("has jwks without keys")
	}
	if c.JWKS != nil {
		for _, k := range c.JWKS.Keys {
			if k["kty"] == "" {
				return errors.New("has a key in jwks without kty")
			}
		}
	}
	return nil
}

func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
