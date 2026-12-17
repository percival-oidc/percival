package handlers_test

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/oidctest"
)

func loginQuery() url.Values {
	return oidctest.Login{ClientID: "web-app", Scope: "openid profile", Verifier: "v"}.AuthorizeQuery()
}

// redirectQuery returns the query of the redirect back to the client.
func redirectQuery(t *testing.T, resp *http.Response) url.Values {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected a redirect, got %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != oidctest.RedirectURI {
		t.Fatalf("redirected to %s, want %s", got, oidctest.RedirectURI)
	}
	return loc.Query()
}

func TestAuthorize_ShowsTheUsersWithTheirClaims(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})

	resp, body := ts.Get(t, "/authorize?"+loginQuery().Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	oidctest.Contains(t, body,
		`name="username"`, `name="password"`, "Alice Perez", "alice@example.com", "employee_id", "12345", "web-app", "openid", "Cancel")
}

func TestAuthorize_RedirectsWithCodeAndState(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	if code := ts.Authorize(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"}); code == "" {
		t.Fatal("expected a code")
	}
}

// With an unknown client or redirect_uri there is nowhere safe to redirect: the error
// shows on screen.
func TestAuthorize_ShowsErrorWhenItCannotRedirect(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tests := map[string]url.Values{
		"unregistered client":   {"client_id": {"unregistered"}, "redirect_uri": {oidctest.RedirectURI}},
		"unregistered redirect": {"client_id": {"web-app"}, "redirect_uri": {"http://evil.test/cb"}},
		"redirect with a query": {"client_id": {"web-app"}, "redirect_uri": {oidctest.RedirectURI + "?x=1"}},
		"missing redirect_uri":  {"client_id": {"web-app"}},
	}
	for name, q := range tests {
		t.Run(name, func(t *testing.T) {
			q.Set("response_type", "code")
			resp, body := ts.Get(t, "/authorize?"+q.Encode())
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 without redirect, got %d", resp.StatusCode)
			}
			oidctest.Contains(t, body, "Cannot start the login")
		})
	}
}

func TestAuthorize_AppWithoutRedirectURIsCannotLogIn(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client {
		return []config.Client{{ClientID: "web-app"}}
	}})
	resp, _ := ts.Get(t, "/authorize?"+loginQuery().Encode())
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAuthorize_RedirectsProtocolErrorsToTheClient(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	tests := map[string]struct {
		set       map[string]string
		wantError string
	}{
		"unsupported response_type": {map[string]string{"response_type": "token"}, "unsupported_response_type"},
		"unknown PKCE method":       {map[string]string{"code_challenge_method": "S512"}, "invalid_request"},
		"unsupported response_mode": {map[string]string{"response_mode": "fragment"}, "invalid_request"},
		"public client without PKCE": {
			map[string]string{"code_challenge": "", "code_challenge_method": ""}, "invalid_request",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			q := loginQuery()
			for k, v := range tt.set {
				q.Set(k, v)
			}
			resp, _ := ts.Get(t, "/authorize?"+q.Encode())
			got := redirectQuery(t, resp)
			if got.Get("error") != tt.wantError || got.Get("state") != "st-1" {
				t.Errorf("unexpected redirect: %v", got)
			}
		})
	}
}

func TestAuthorize_CancelSendsAccessDenied(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	form := loginQuery()
	form.Set("action", "cancel")

	resp, _ := ts.PostForm(t, "/authorize", form)
	got := redirectQuery(t, resp)
	if got.Get("error") != "access_denied" || got.Get("state") != "st-1" || got.Get("code") != "" {
		t.Errorf("unexpected redirect: %v", got)
	}
}

func TestAuthorize_UnknownUserAsksAgain(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	form := loginQuery()
	form.Set("username", "mallory")
	form.Set("password", "x")

	resp, body := ts.PostForm(t, "/authorize", form)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	oidctest.Contains(t, body, `There is no user &#34;mallory&#34;`, `value="mallory"`)
}

func TestAuthorize_SignInForm(t *testing.T) {
	bob := config.User{Username: "bob", Password: "s3cret", Claims: map[string]any{"name": "Bob Silva"}}
	ts := oidctest.NewServer(t, oidctest.Options{Users: []config.User{oidctest.Alice, bob}})
	signIn := func(username, password string) (*http.Response, string) {
		form := loginQuery()
		form.Set("username", username)
		form.Set("password", password)
		return ts.PostForm(t, "/authorize", form)
	}

	t.Run("the right password signs in", func(t *testing.T) {
		resp, _ := signIn("bob", "s3cret")
		if code := redirectQuery(t, resp).Get("code"); code == "" {
			t.Fatal("expected a code")
		}
	})

	t.Run("a wrong password asks again", func(t *testing.T) {
		for _, password := range []string{"wrong", ""} {
			resp, body := signIn("bob", password)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("password %q: expected 401, got %d", password, resp.StatusCode)
			}
			oidctest.Contains(t, body, "Wrong password", `value="bob"`)
		}
	})

	t.Run("a user without a password signs in with any", func(t *testing.T) {
		for _, password := range []string{"", "anything"} {
			resp, _ := signIn("alice", password)
			if code := redirectQuery(t, resp).Get("code"); code == "" {
				t.Fatalf("password %q: expected a code", password)
			}
		}
	})
}

func TestAuthorize_PickingAUser(t *testing.T) {
	bob := config.User{Username: "bob", Password: "s3cret", Claims: map[string]any{"name": "Bob Silva"}}
	ts := oidctest.NewServer(t, oidctest.Options{Users: []config.User{oidctest.Alice, bob}})

	t.Run("signs in with a click", func(t *testing.T) {
		ts.Authorize(t, oidctest.Login{ClientID: "web-app", Scope: "openid", Verifier: "v"})
	})

	t.Run("asks for the password when the user has one", func(t *testing.T) {
		form := loginQuery()
		form.Set("username", "bob")
		resp, body := ts.PostForm(t, "/authorize", form)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		oidctest.Contains(t, body, `name="username" value="bob"`)
		if strings.Contains(body, "Wrong password") {
			t.Error("picking a user isn't a failed sign-in")
		}
	})

	t.Run("then signs in with it", func(t *testing.T) {
		tok := ts.LoginTokens(t, oidctest.Login{
			ClientID: "web-app", Scope: "openid", Username: "bob", Password: "s3cret", Verifier: "v",
		})
		oidctest.RequireClaim(t, ts.Claims(t, tok["id_token"]), "name", "Bob Silva")
	})
}

func TestAuthorize_PermissiveMode(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Permissive: true})

	t.Run("an unregistered client logs in with any redirect", func(t *testing.T) {
		q := loginQuery()
		q.Set("client_id", "unregistered")
		q.Set("redirect_uri", "http://localhost:3000/anything")
		q.Set("username", "alice")
		resp, _ := ts.PostForm(t, "/authorize", q)
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") == "" {
			t.Fatalf("expected a redirect, got %d", resp.StatusCode)
		}
	})

	t.Run("registered clients keep their redirect_uris", func(t *testing.T) {
		q := loginQuery()
		q.Set("redirect_uri", "http://localhost:3000/anything")
		if resp, _ := ts.Get(t, "/authorize?"+q.Encode()); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
	})
}

func TestAuthorize_ConfidentialClientsCanSkipPKCE(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{Clients: func(string) []config.Client {
		return []config.Client{{ClientID: "bff", ClientSecret: "s3cr3t", RedirectURIs: []string{oidctest.RedirectURI}}}
	}})
	q := url.Values{
		"client_id": {"bff"}, "redirect_uri": {oidctest.RedirectURI}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"st-1"},
	}
	if resp, _ := ts.Get(t, "/authorize?"+q.Encode()); resp.StatusCode != http.StatusOK {
		t.Fatalf("expected the login screen, got %d", resp.StatusCode)
	}
}

func TestAuthorize_LoginHintFillsTheUsername(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	q := loginQuery()
	q.Set("login_hint", "bob")

	_, body := ts.Get(t, "/authorize?"+q.Encode())
	oidctest.Contains(t, body, `name="username" value="bob"`)
}

func TestAuthorize_FormPost(t *testing.T) {
	ts := oidctest.NewServer(t, oidctest.Options{})
	form := loginQuery()
	form.Set("response_mode", "form_post")

	t.Run("the login screen keeps the response_mode", func(t *testing.T) {
		_, body := ts.Get(t, "/authorize?"+form.Encode())
		oidctest.Contains(t, body, `name="response_mode" value="form_post"`)
	})

	t.Run("the code is posted to redirect_uri", func(t *testing.T) {
		signIn := maps.Clone(form)
		signIn.Set("username", "alice")
		resp, body := ts.PostForm(t, "/authorize", signIn)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected the form post page, got %d", resp.StatusCode)
		}
		oidctest.Contains(t, body, `method="post" action="`+oidctest.RedirectURI+`"`, `name="state" value="st-1"`)
		code := formValue(t, body, "code")
		f := codeForm(code)
		if status, tok := ts.Token(t, f); status != http.StatusOK {
			t.Fatalf("the posted code doesn't redeem: %d %v", status, tok)
		}
	})

	t.Run("errors are posted too", func(t *testing.T) {
		cancel := maps.Clone(form)
		cancel.Set("action", "cancel")
		_, body := ts.PostForm(t, "/authorize", cancel)
		oidctest.Contains(t, body, `name="error" value="access_denied"`, `name="state" value="st-1"`)
	})
}

// formValue returns the value of the hidden field name in an HTML page.
func formValue(t *testing.T, body, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no field %q in the page", name)
	}
	rest := body[i+len(marker):]
	return rest[:strings.Index(rest, `"`)]
}
