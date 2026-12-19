// Package ui renders the provider's HTML pages: the login screen and the home page.
package ui

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets
var assetsFS embed.FS

// Assets holds the files the pages load: the fonts and the favicon.
var Assets = mustSub(assetsFS, "assets")

func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"inc": func(i int) int { return i + 1 },
}).ParseFS(templateFS, "templates/*.html"))

// Render writes page name with data.
func Render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes()) //nolint:errcheck // nothing to do if the client went away
}

// Message writes a page with a title and a detail (errors, logout).
func Message(w http.ResponseWriter, status int, title, detail string) {
	Render(w, status, "message.html", map[string]any{"Title": title, "Detail": detail})
}

// Claims already shown as name or subtitle, or that add nothing to the card.
var hiddenInCard = map[string]bool{
	"sub": true, "oid": true, "name": true, "preferred_username": true, "email": true, "tid": true,
}

type ClaimView struct{ Key, Value string }

// UserView is a user's card on the login screen and the home page.
type UserView struct {
	Username, Name, Initials, Subtitle string
	Claims                             []ClaimView
	Tone                               int // the avatar's colors: one of four, fixed by the username
	HasPassword                        bool
}

// UserViews builds the cards of every user.
func UserViews(p *provider.Provider) []UserView {
	users := p.Users()
	views := make([]UserView, 0, len(users))
	for i := range users {
		views = append(views, newUserView(p, &users[i]))
	}
	return views
}

func newUserView(p *provider.Provider, u *config.User) UserView {
	c := p.IdentityClaims(u)
	v := UserView{Username: u.Username, Name: fmt.Sprint(c["name"]), HasPassword: u.Password != ""}
	v.Subtitle = fmt.Sprint(c["preferred_username"])
	if email, ok := c["email"].(string); ok && email != v.Subtitle {
		v.Subtitle += " · " + email
	}
	v.Initials = initials(v.Name)
	h := fnv.New32a()
	h.Write([]byte(u.Username)) //nolint:errcheck // hash.Hash.Write never fails
	v.Tone = int(h.Sum32() % 4)
	keys := make([]string, 0, len(c))
	for k := range c {
		if !hiddenInCard[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		v.Claims = append(v.Claims, ClaimView{Key: k, Value: claimString(c[k])})
	}
	return v
}

func initials(name string) string {
	var out []rune
	for w := range strings.FieldsSeq(name) {
		r := []rune(w)
		if len(r) > 0 && unicode.IsLetter(r[0]) {
			out = append(out, unicode.ToUpper(r[0]))
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

func claimString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
