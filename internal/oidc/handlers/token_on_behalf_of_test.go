package handlers_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

const workloadSubject = "system:serviceaccount:orders:api"

// oboClients registers the web app (public) and the orders API, which exposes api://orders
// and does OBO to a downstream API with the credential withCreds gives it.
func oboClients(withCreds func(*config.Client)) func(string) []config.Client {
	return func(string) []config.Client {
		api := config.Client{ClientID: "orders-api", IdentifierURIs: []string{"api://orders"}}
		withCreds(&api)
		return []config.Client{oidctest.WebApp, api}
	}
}

// userTokenForAPI logs alice in through the web app and returns her access token for api://orders.
func userTokenForAPI(t *testing.T, ts *oidctest.Server) string {
	t.Helper()
	tok := ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid api://orders/access", Verifier: "v"})
	oidctest.RequireClaim(t, ts.Claims(t, tok["access_token"]), "aud", "orders-api")
	return fmt.Sprint(tok["access_token"])
}

func oboForm(assertion string) url.Values {
	return url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "requested_token_use": {"on_behalf_of"},
		"client_id": {"orders-api"}, "assertion": {assertion}, "scope": {"api://downstream/.default"},
	}
}

func TestOnBehalfOf_WithClientSecret(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: oboClients(func(c *config.Client) { c.ClientSecret = "s3cr3t" })})
	form := oboForm(userTokenForAPI(t, ts))
	form.Set("client_secret", "s3cr3t")

	status, tok := ts.Token(t, form)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d %v", status, tok)
	}
	if tok["id_token"] != nil {
		t.Error("OBO must not return an id_token")
	}
	at := ts.Claims(t, tok["access_token"])
	oidctest.RequireClaim(t, at, "aud", "api://downstream")
	oidctest.RequireClaim(t, at, "azp", "orders-api")
	oidctest.RequireClaim(t, at, "employee_id", "12345")
	oidctest.RequireClaim(t, at, "preferred_username", "alice@example.com")
	if _, ok := at["scp"]; ok {
		t.Error(".default must not produce scp")
	}
}

func TestOnBehalfOf_Rejections(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: oboClients(func(c *config.Client) { c.ClientSecret = "s3cr3t" })})
	userToken := userTokenForAPI(t, ts)
	webAppToken := fmt.Sprint(ts.LoginTokens(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})["access_token"])

	tests := map[string]struct {
		mutate     func(url.Values)
		wantError  string
		wantStatus int
	}{
		"public client": {
			func(f url.Values) {
				f.Set("client_id", "web-app")
				f.Del("client_secret")
			},
			"unauthorized_client", http.StatusBadRequest,
		},
		"missing credential": {
			func(f url.Values) { f.Del("client_secret") }, "invalid_client", http.StatusUnauthorized,
		},
		"token for another audience": {
			func(f url.Values) { f.Set("assertion", webAppToken) }, "invalid_grant", http.StatusBadRequest,
		},
		"assertion not issued here": {
			func(f url.Values) { f.Set("assertion", "a.b.c") }, "invalid_grant", http.StatusBadRequest,
		},
		"missing requested_token_use": {
			func(f url.Values) { f.Del("requested_token_use") }, "invalid_request", http.StatusBadRequest,
		},
		"missing scope": {
			func(f url.Values) { f.Del("scope") }, "invalid_request", http.StatusBadRequest,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			form := oboForm(userToken)
			form.Set("client_secret", "s3cr3t")
			tt.mutate(form)
			status, body := ts.Token(t, form)
			oidctest.RequireError(t, status, body, tt.wantStatus, tt.wantError)
		})
	}
}

// workloadTokens starts a second provider that plays the platform's issuer (Kubernetes)
// and returns it with a function that issues the workload's token for an audience. It runs
// in permissive mode, so any service account can ask for a token.
func workloadTokens(t *testing.T) (*oidctest.Server, func(audience string) string) {
	t.Helper()
	platform := oidctest.NewServer(t, oidctest.Options{Permissive: true})
	return platform, func(audience string) string {
		status, tok := platform.Token(t, url.Values{
			"grant_type": {"client_credentials"}, "client_id": {workloadSubject},
			"client_secret": {"x"}, "scope": {audience + "/.default"},
		})
		if status != http.StatusOK {
			t.Fatalf("workload token: %d %v", status, tok)
		}
		return fmt.Sprint(tok["access_token"])
	}
}

func workloadForm(t *testing.T, ts *oidctest.Server, assertion string) url.Values {
	t.Helper()
	form := oboForm(userTokenForAPI(t, ts))
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	return form
}

// Workload identity: the orders API sends the token its platform gave it as
// client_assertion instead of a secret.
func TestOnBehalfOf_WithWorkloadIdentity(t *testing.T) {
	platform, workloadToken := workloadTokens(t)
	ts := oidctest.NewServer(t, oidctest.Options{Clients: oboClients(func(c *config.Client) {
		c.FederatedCredentials = []config.FederatedCredential{{Issuer: platform.Issuer, Subject: workloadSubject}}
	})})

	t.Run("valid assertion", func(t *testing.T) {
		status, tok := ts.Token(t, workloadForm(t, ts, workloadToken(config.DefaultWorkloadAudience)))
		if status != http.StatusOK {
			t.Fatalf("expected 200, got %d %v", status, tok)
		}
		at := ts.Claims(t, tok["access_token"])
		oidctest.RequireClaim(t, at, "aud", "api://downstream")
		oidctest.RequireClaim(t, at, "azp", "orders-api")
		oidctest.RequireClaim(t, at, "employee_id", "12345")
	})

	t.Run("assertion for another audience", func(t *testing.T) {
		status, body := ts.Token(t, workloadForm(t, ts, workloadToken("api://other")))
		oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
	})

	t.Run("issuer that differs by a trailing slash", func(t *testing.T) {
		ts := oidctest.NewServer(t, oidctest.Options{Clients: oboClients(func(c *config.Client) {
			c.FederatedCredentials = []config.FederatedCredential{{Issuer: platform.Issuer + "/", Subject: workloadSubject}}
		})})
		status, body := ts.Token(t, workloadForm(t, ts, workloadToken(config.DefaultWorkloadAudience)))
		oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
	})

	t.Run("assertion from an untrusted issuer", func(t *testing.T) {
		_, otherToken := workloadTokens(t)
		status, body := ts.Token(t, workloadForm(t, ts, otherToken(config.DefaultWorkloadAudience)))
		oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
	})
}

// The audience a workload token needs comes from the federated credential, then from
// workload_identity.default_audience, then from the built-in default.
func TestOnBehalfOf_WorkloadIdentityAudience(t *testing.T) {
	platform, workloadToken := workloadTokens(t)
	tests := map[string]struct {
		defaultAudience string
		accepted        string
		rejected        string
		credential      []string
	}{
		"configured default": {
			defaultAudience: "api://platform-exchange",
			accepted:        "api://platform-exchange", rejected: config.DefaultWorkloadAudience,
		},
		"credential audiences win": {
			defaultAudience: "api://platform-exchange", credential: []string{"sts.amazonaws.com"},
			accepted: "sts.amazonaws.com", rejected: "api://platform-exchange",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ts := oidctest.NewServer(t, oidctest.Options{
				WorkloadAudience: tt.defaultAudience,
				Clients: oboClients(func(c *config.Client) {
					c.FederatedCredentials = []config.FederatedCredential{
						{Issuer: platform.Issuer, Subject: workloadSubject, Audiences: tt.credential},
					}
				}),
			})
			if status, body := ts.Token(t, workloadForm(t, ts, workloadToken(tt.accepted))); status != http.StatusOK {
				t.Errorf("%s: expected 200, got %d %v", tt.accepted, status, body)
			}
			status, body := ts.Token(t, workloadForm(t, ts, workloadToken(tt.rejected)))
			oidctest.RequireError(t, status, body, http.StatusUnauthorized, "invalid_client")
		})
	}
}

// The assertion must be an access token: an id_token is for the app that logged the user
// in, even when that app is the API itself.
func TestOnBehalfOf_RejectsIDTokens(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: oboClients(func(c *config.Client) {
		c.ClientSecret = "s3cr3t"
		c.RedirectURIs = []string{oidctest.RedirectURI}
	})})
	code := ts.Authorize(t, oidctest.Login{ClientID: "orders-api", Scope: "openid", Verifier: "v"})
	form := codeForm(code)
	form.Set("client_id", "orders-api")
	_, tok := ts.TokenBasic(t, form, "orders-api", "s3cr3t")
	oidctest.RequireClaim(t, ts.Claims(t, tok["id_token"]), "aud", "orders-api")

	form = oboForm(fmt.Sprint(tok["id_token"]))
	form.Set("client_secret", "s3cr3t")
	status, body := ts.Token(t, form)
	oidctest.RequireError(t, status, body, http.StatusBadRequest, "invalid_grant")
}

// With pairwise subjects, the downstream API gets the sub that is its own for the user,
// the same it gets when the user logs in to an app that calls it directly.
func TestOnBehalfOf_PairwiseSubjects(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{
		SubjectType: "pairwise",
		Clients:     oboClients(func(c *config.Client) { c.ClientSecret = "s3cr3t" }),
	})
	userToken := userTokenForAPI(t, ts)
	form := oboForm(userToken)
	form.Set("client_secret", "s3cr3t")
	_, tok := ts.Token(t, form)
	obo := ts.Claims(t, tok["access_token"])
	direct := ts.Claims(t, ts.LoginTokens(t, oidctest.Login{
		ClientID: "web-app", Scope: "openid api://downstream/.default", Verifier: "v",
	})["access_token"])

	if obo["sub"] == ts.Claims(t, userToken)["sub"] {
		t.Error("the downstream API must get a sub of its own")
	}
	if obo["sub"] != direct["sub"] {
		t.Errorf("OBO sub %v, want the API's own sub %v", obo["sub"], direct["sub"])
	}
	if obo["oid"] != direct["oid"] {
		t.Error("oid must be the same")
	}
}
