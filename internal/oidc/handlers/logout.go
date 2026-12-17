package handlers

import (
	"net/http"
	"net/url"

	"github.com/percival-oidc/percival/internal/oidc/ui"
)

// NewLogoutHandler serves the end_session_endpoint (RP-Initiated Logout). The provider
// keeps no session, so it only redirects to post_logout_redirect_uri with the state.
func NewLogoutHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if target := q.Get("post_logout_redirect_uri"); target != "" {
			if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
				params := url.Values{}
				if st := q.Get("state"); st != "" {
					params.Set("state", st)
				}
				redirectWith(w, r, target, params)
				return
			}
		}
		ui.Message(w, http.StatusOK, "Signed out",
			"The mock keeps no session: the next login shows the user picker again.")
	}
}
