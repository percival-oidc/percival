package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
	"github.com/percival-oidc/percival/internal/oidc/ui"
)

// authorizeRequest is an authorization request (OpenID Connect Core 3.1.2.1). The login
// screen posts it back with every answer, so it travels as query on GET and as form on POST.
type authorizeRequest struct {
	ClientID, RedirectURI, ResponseType, ResponseMode, Scope, State, Nonce string
	CodeChallenge, CodeChallengeMethod                                     string
}

func authorizeRequestFrom(v url.Values) authorizeRequest {
	return authorizeRequest{
		ClientID: v.Get("client_id"), RedirectURI: v.Get("redirect_uri"), ResponseType: v.Get("response_type"),
		ResponseMode: v.Get("response_mode"), Scope: v.Get("scope"), State: v.Get("state"), Nonce: v.Get("nonce"),
		CodeChallenge: v.Get("code_challenge"), CodeChallengeMethod: v.Get("code_challenge_method"),
	}
}

func (a authorizeRequest) values() url.Values {
	v := url.Values{}
	for name, value := range map[string]string{
		"client_id": a.ClientID, "redirect_uri": a.RedirectURI, "response_type": a.ResponseType,
		"response_mode": a.ResponseMode, "scope": a.Scope, "state": a.State, "nonce": a.Nonce,
		"code_challenge": a.CodeChallenge, "code_challenge_method": a.CodeChallengeMethod,
	} {
		if value != "" {
			v.Set(name, value)
		}
	}
	return v
}

// check returns either a problem to show on screen (unknown client or redirect_uri: there
// is nowhere safe to send the browser) or an error to send back to the client. A public
// client must use PKCE, as OAuth 2.1 requires: it has no secret to protect its codes.
func (a authorizeRequest) check(p *provider.Provider) (string, *provider.Error) {
	c, ok := p.Client(a.ClientID)
	switch {
	case !ok:
		return fmt.Sprintf("Unknown client_id: %q.", a.ClientID), nil
	case a.RedirectURI == "":
		return "Missing redirect_uri.", nil
	case !c.AllowsRedirect(a.RedirectURI):
		return fmt.Sprintf("redirect_uri %s is not registered for %s.", a.RedirectURI, c.ClientID), nil
	case !slices.Contains([]string{"", "query", "form_post"}, a.ResponseMode):
		return "", provider.ErrInvalidRequest("unsupported response_mode: use query or form_post")
	case a.ResponseType != "code":
		return "", provider.ErrUnsupportedResponseType("only response_type=code is supported")
	case !slices.Contains([]string{"", "plain", "S256"}, a.CodeChallengeMethod):
		return "", provider.ErrInvalidRequest("unsupported code_challenge_method")
	case a.CodeChallengeMethod != "" && a.CodeChallenge == "":
		return "", provider.ErrInvalidRequest("missing code_challenge")
	case a.CodeChallenge == "" && c.Registered && !c.Confidential():
		return "", provider.ErrInvalidRequest("%s is a public client: code_challenge is required (PKCE)", c.ClientID)
	}
	return "", nil
}

// accept checks the request and answers it when it can't go on. It reports whether the
// login can continue.
func (a authorizeRequest) accept(w http.ResponseWriter, r *http.Request, p *provider.Provider) bool {
	problem, oerr := a.check(p)
	switch {
	case problem != "":
		ui.Message(w, http.StatusBadRequest, "Cannot start the login", problem)
	case oerr != nil:
		a.redirect(w, r, url.Values{"error": {oerr.Code}, "error_description": {oerr.Description}})
	default:
		return true
	}
	return false
}

// redirect sends the browser back to the client with params and the request's state: in
// the query of redirect_uri or, with response_mode=form_post, posted to it.
func (a authorizeRequest) redirect(w http.ResponseWriter, r *http.Request, params url.Values) {
	if a.State != "" {
		params.Set("state", a.State)
	}
	if a.ResponseMode == "form_post" {
		formPost(w, a.RedirectURI, params)
		return
	}
	redirectWith(w, r, a.RedirectURI, params)
}

// loginPage is what the login screen shows. Username fills the form: with the login_hint,
// and again after a failed sign-in or after picking a user that has a password.
type loginPage struct {
	ClientID    string
	RedirectURI string
	Username    string
	Error       string
	Request     []hiddenField
	Scopes      []string
	Users       []ui.UserView
	PKCE        bool
}

func (a authorizeRequest) page(p *provider.Provider) loginPage {
	return loginPage{
		Request: hiddenFields(a.values()), ClientID: a.ClientID, RedirectURI: a.RedirectURI,
		PKCE: a.CodeChallenge != "", Scopes: strings.Fields(a.Scope), Users: ui.UserViews(p),
	}
}

// NewAuthorizeHandler starts a login: it checks the request and shows the login screen,
// with the username of the login_hint already typed.
func NewAuthorizeHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := authorizeRequestFrom(r.URL.Query())
		if !a.accept(w, r, p) {
			return
		}
		page := a.page(p)
		page.Username = r.URL.Query().Get("login_hint")
		ui.Render(w, http.StatusOK, "login.html", page)
	}
}

// NewAuthorizeSubmitHandler takes the answers of the login screen. Canceling sends the
// client access_denied. The form signs a user in with their username and password; a user
// without a password signs in with any. Picking a user from the list signs them in with a
// click, unless they have a password: then the form asks for it.
func NewAuthorizeSubmitHandler(p *provider.Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			ui.Message(w, http.StatusBadRequest, "Invalid form", err.Error())
			return
		}
		a := authorizeRequestFrom(r.PostForm)
		if !a.accept(w, r, p) {
			return
		}
		if r.PostForm.Get("action") == "cancel" {
			e := provider.ErrAccessDenied("the user canceled the login")
			a.redirect(w, r, url.Values{"error": {e.Code}, "error_description": {e.Description}})
			return
		}

		page := a.page(p)
		page.Username = r.PostForm.Get("username")
		if u, ok := p.User(page.Username); ok && u.Password != "" && !r.PostForm.Has("password") {
			ui.Render(w, http.StatusOK, "login.html", page)
			return
		}
		user, err := p.SignIn(page.Username, r.PostForm.Get("password"))
		switch {
		case errors.Is(err, provider.ErrWrongPassword):
			page.Error = "Wrong password. Try again."
			ui.Render(w, http.StatusUnauthorized, "login.html", page)
			return
		case err != nil:
			page.Error = fmt.Sprintf("There is no user %q.", page.Username)
			ui.Render(w, http.StatusUnauthorized, "login.html", page)
			return
		}

		code := p.NewCode(provider.AuthCode{
			ClientID: a.ClientID, RedirectURI: a.RedirectURI, Nonce: a.Nonce,
			CodeChallenge: a.CodeChallenge, CodeChallengeMethod: a.CodeChallengeMethod,
			Scopes: strings.Fields(a.Scope), Claims: p.IdentityClaims(user),
		})
		a.redirect(w, r, url.Values{"code": {code}})
	}
}
