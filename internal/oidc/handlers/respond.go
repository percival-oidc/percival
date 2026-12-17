// Package handlers has one file per provider endpoint. Handlers translate HTTP into
// provider operations and nothing else.
package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/percival-oidc/percival/internal/oidc/provider"
	"github.com/percival-oidc/percival/internal/oidc/ui"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck // nothing to do if the client went away
}

// writeError writes an OAuth error (RFC 6749, section 5.2).
func writeError(w http.ResponseWriter, e *provider.Error) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, e.Status(), map[string]string{"error": e.Code, "error_description": e.Description})
}

// writeTokens writes a /token response, which must not be cached.
func writeTokens(w http.ResponseWriter, resp *provider.TokenResponse) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

// redirectWith redirects to target, adding params to its query.
func redirectWith(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// formPost answers with a page that posts params to target as soon as it loads (OAuth 2.0
// Form Post Response Mode), so they travel in a body rather than in the URL.
func formPost(w http.ResponseWriter, target string, params url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	ui.Render(w, http.StatusOK, "form_post.html", map[string]any{"Action": target, "Fields": hiddenFields(params)})
}

type hiddenField struct{ Name, Value string }

// hiddenFields turns values into hidden form fields, sorted by name.
func hiddenFields(v url.Values) []hiddenField {
	fields := make([]hiddenField, 0, len(v))
	for name := range v {
		fields = append(fields, hiddenField{name, v.Get(name)})
	}
	slices.SortFunc(fields, func(x, y hiddenField) int { return strings.Compare(x.Name, y.Name) })
	return fields
}
