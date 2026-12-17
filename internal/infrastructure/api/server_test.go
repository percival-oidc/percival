package api_test

import (
	"net/http"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/api/apitest"
)

func TestServer_HealthChecks(t *testing.T) {
	ts := apitest.NewServer(t)
	for _, path := range []string{"/livez", "/readyz"} {
		resp, err := ts.Client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: got %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestServer_RoutesGetTheMiddlewares(t *testing.T) {
	ts := apitest.NewServer(t)
	ts.Router().HandleFunc("GET /panic", func(http.ResponseWriter, *http.Request) { panic("boom") })

	resp, err := ts.Client.Get(ts.URL + "/panic")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("recovery: got %d, want 500", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Error("CORS headers missing")
	}
}
