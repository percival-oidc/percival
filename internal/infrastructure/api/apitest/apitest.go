// Package apitest runs the real HTTP server in tests, on a loopback port.
package apitest

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"

	"github.com/percival-oidc/percival/internal/infrastructure/api"
	"github.com/percival-oidc/percival/internal/infrastructure/config"
)

// Server is the real api.Server, listening on loopback. Tests talk to it with net/http,
// so a request goes through everything a production request meets: middleware, routing
// and handlers. A test therefore knows only the wire contract, and what sits behind it
// can be refactored freely.
//
// It embeds *api.Server, so it satisfies api.RouterProvider and can be handed straight
// to a domain's RegisterHTTPRoutes.
type Server struct {
	*api.Server
	// Client reaches the server. It is an ordinary *http.Client except for two things: it
	// does not follow redirects (in OIDC the redirect is the answer) and it remembers each
	// exchange to print if the test fails.
	Client *http.Client
	// URL is the server's base address, "http://127.0.0.1:<port>".
	URL string
}

// NewServer starts the real server on a loopback port. It stops when the test ends.
func NewServer(t *testing.T) *Server {
	t.Helper()

	srv := api.New(
		&config.Config{},
		slog.New(slog.NewJSONHandler(io.Discard, nil)),
	)

	listener := httptest.NewServer(srv.Handler())
	t.Cleanup(listener.Close)

	client := listener.Client()
	recorder := &recordingTransport{base: client.Transport}
	client.Transport = recorder
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// Printing the exchange on failure is most of what makes a failing HTTP test readable.
	// Only on failure: a passing test stays quiet.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, exchange := range recorder.exchanges {
			t.Log(exchange)
		}
	})

	return &Server{Server: srv, Client: client, URL: listener.URL}
}

// recordingTransport keeps every exchange so a failing test can print them. It changes
// nothing about the request or the response.
type recordingTransport struct {
	base      http.RoundTripper
	exchanges []string
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		rt.exchanges = append(rt.exchanges, fmt.Sprintf("%s %s\nrequest failed: %v", req.Method, req.URL.Path, err))
		return nil, err
	}
	// true: DumpResponse puts the body back, so the test still reads it.
	if dump, dumpErr := httputil.DumpResponse(resp, true); dumpErr == nil {
		rt.exchanges = append(rt.exchanges, fmt.Sprintf("%s %s\n%s", req.Method, req.URL.Path, dump))
	}
	return resp, nil
}
