package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig_Defaults(t *testing.T) {
	t.Setenv("PORT", "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != 8080 || cfg.LogLevel != "info" || cfg.LogFormat != "json" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadConfig_InvalidPort(t *testing.T) {
	for _, port := range []string{"abc", "0", "70000"} {
		t.Run(port, func(t *testing.T) {
			t.Setenv("PORT", port)
			if _, err := LoadConfig(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

// writeConfig writes a YAML config file in a fresh directory and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadProviderConfig_Defaults(t *testing.T) {
	cfg, err := LoadProviderConfig(writeConfig(t, "users: [{username: alice}]"), 9000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Issuer != "http://localhost:9000" {
		t.Errorf("issuer: got %q", cfg.Issuer)
	}
	if cfg.TokenTTL != time.Hour || cfg.RefreshTTL != 24*time.Hour {
		t.Errorf("unexpected TTLs: %s %s", cfg.TokenTTL, cfg.RefreshTTL)
	}
	if cfg.WorkloadIdentity.DefaultAudience != DefaultWorkloadAudience {
		t.Errorf("default audience: got %q", cfg.WorkloadIdentity.DefaultAudience)
	}
	if cfg.Permissive || len(cfg.Clients) != 0 {
		t.Errorf("expected no clients and strict mode, got %+v", cfg)
	}
}

func TestLoadProviderConfig_ReadsConfigYAMLFromTheWorkingDirectory(t *testing.T) {
	t.Chdir(filepath.Dir(writeConfig(t, "users:\n  - username: alice\n")))
	cfg, err := LoadProviderConfig("", 8080)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Users[0].Username != "alice" {
		t.Errorf("expected config.yaml to be read, got %+v", cfg.Users)
	}
}

func TestLoadProviderConfig_NeedsAFile(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := LoadProviderConfig("", 8080); err == nil {
		t.Error("without config.yaml: expected an error")
	}
	if _, err := LoadProviderConfig(filepath.Join(t.TempDir(), "missing.yaml"), 8080); err == nil {
		t.Error("with a CONFIG_FILE that doesn't exist: expected an error")
	}
}

func TestLoadProviderConfig_FullFile(t *testing.T) {
	path := writeConfig(t, `
issuer: http://mock:8080/
tenant_id: tenant-1
token_ttl: 5m
refresh_ttl: 2h
workload_identity:
  default_audience: api://token-exchange
permissive: true
users:
  - username: alice
    password: s3cret
    claims:
      name: Alice Perez
      employee_id: 12345
      roles: [admin]
clients:
  - client_id: web-app
    redirect_uris: [http://localhost:8000/callback]
  - client_id: orders-api
    identifier_uris: [api://orders]
    federated_credentials:
      - issuer: https://k8s.test
        subject: system:serviceaccount:orders:api
`)
	cfg, err := LoadProviderConfig(path, 8080)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Issuer != "http://mock:8080" {
		t.Errorf("issuer should lose the trailing slash, got %q", cfg.Issuer)
	}
	if cfg.TenantID != "tenant-1" || cfg.TokenTTL != 5*time.Minute || cfg.RefreshTTL != 2*time.Hour {
		t.Errorf("unexpected settings: %+v", cfg)
	}
	if cfg.WorkloadIdentity.DefaultAudience != "api://token-exchange" {
		t.Errorf("default audience: got %q", cfg.WorkloadIdentity.DefaultAudience)
	}
	if !cfg.Permissive || cfg.Users[0].Password != "s3cret" {
		t.Errorf("permissive and password: got %+v", cfg)
	}
	if cfg.Users[0].Claims["employee_id"] != 12345 {
		t.Errorf("claims: got %+v", cfg.Users[0].Claims)
	}
	if cfg.Clients[0].Confidential() || !cfg.Clients[1].Confidential() {
		t.Errorf("clients: got %+v", cfg.Clients)
	}
}

func TestLoadProviderConfig_SigningKeyFileIsRelativeToTheConfig(t *testing.T) {
	path := writeConfig(t, "signing_key_file: key.pem\nusers: [{username: alice}]\n")
	pem := "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "key.pem"), []byte(pem), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir()) // somewhere else
	cfg, err := LoadProviderConfig(path, 8080)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.SigningKeyPEM != pem {
		t.Errorf("signing key: got %q", cfg.SigningKeyPEM)
	}
}

func TestLoadProviderConfig_Errors(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{name: "empty file", yaml: "", wantErr: "at least one user"},
		{name: "no users", yaml: "issuer: http://x", wantErr: "at least one user"},
		{name: "unknown field", yaml: "users:\n  - usernme: alice\n", wantErr: "usernme"},
		{name: "duplicated username", yaml: "users: [{username: a}, {username: a}]", wantErr: "duplicated"},
		{
			name:    "federated credential without subject",
			yaml:    "users: [{username: a}]\nclients: [{client_id: api, federated_credentials: [{issuer: x}]}]",
			wantErr: "federated credential",
		},
		{
			name:    "relative redirect_uri",
			yaml:    "users: [{username: a}]\nclients: [{client_id: web, redirect_uris: [/callback]}]",
			wantErr: "redirect_uri",
		},
		{
			name:    "jwks and jwks_uri",
			yaml:    "users: [{username: a}]\nclients: [{client_id: c, jwks_uri: 'https://c/jwks', jwks: {keys: [{kty: RSA}]}}]",
			wantErr: "both jwks_uri and jwks",
		},
		{
			name:    "relative jwks_uri",
			yaml:    "users: [{username: a}]\nclients: [{client_id: c, jwks_uri: /jwks}]",
			wantErr: "jwks_uri",
		},
		{
			name:    "jwks without keys",
			yaml:    "users: [{username: a}]\nclients: [{client_id: c, jwks: {keys: []}}]",
			wantErr: "without keys",
		},
		{
			name:    "key without kty",
			yaml:    "users: [{username: a}]\nclients: [{client_id: c, jwks: {keys: [{n: abc}]}}]",
			wantErr: "kty",
		},
		{name: "unknown subject_type", yaml: "users: [{username: a}]\nsubject_type: secret", wantErr: "subject_type"},
		{name: "invalid TTL", yaml: "token_ttl: one hour", wantErr: "one hour"},
		{name: "negative TTL", yaml: "refresh_ttl: -1h", wantErr: "positive"},
		{name: "missing signing key", yaml: "signing_key_file: nope.pem", wantErr: "signing_key_file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadProviderConfig(writeConfig(t, tt.yaml), 8080)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected an error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestLoadProviderConfig_SubjectType(t *testing.T) {
	for yaml, want := range map[string]string{
		"users: [{username: a}]":                         SubjectPublic,
		"users: [{username: a}]\nsubject_type: pairwise": SubjectPairwise,
	} {
		cfg, err := LoadProviderConfig(writeConfig(t, yaml), 8080)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SubjectType != want {
			t.Errorf("%q: got subject_type %q, want %q", yaml, cfg.SubjectType, want)
		}
	}
}
