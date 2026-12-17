package middlewares

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoggingMiddleware_LogsPathAndStatusWithoutQuery(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	handler := LoggingMiddleware(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))

	req := httptest.NewRequest(http.MethodGet, "/callback?code=secret-code", nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	if !strings.Contains(out, `"path":"/callback"`) || !strings.Contains(out, `"status":302`) {
		t.Errorf("expected path and status in the log, got %s", out)
	}
	if strings.Contains(out, "secret-code") {
		t.Errorf("the query must not be logged: %s", out)
	}
}
