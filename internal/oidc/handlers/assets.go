package handlers

import (
	"net/http"

	"github.com/percival-oidc/percival/internal/oidc/ui"
)

// NewAssetsHandler serves the files the pages load (ui.Assets) under prefix.
func NewAssetsHandler(prefix string) http.Handler {
	files := http.StripPrefix(prefix, http.FileServerFS(ui.Assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
}
