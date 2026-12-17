package middlewares

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/percival-oidc/percival/internal/infrastructure/logging"
)

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

// WriteHeader keeps the status code, because http.ResponseWriter does not expose it.
func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// LoggingMiddleware logs every request with its status. Only the path: the query of an
// OIDC request can carry codes or tokens.
func LoggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqLogger := logger.With(
			slog.String("remote_ip", r.RemoteAddr),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
		)
		ctx := context.WithValue(r.Context(), logging.CtxLoggerKey{}, reqLogger)
		wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		defer func() {
			if wrapped.statusCode >= 500 {
				reqLogger.ErrorContext(ctx, "Request failed", slog.Int("status", wrapped.statusCode))
			} else {
				reqLogger.InfoContext(ctx, "Request completed", slog.Int("status", wrapped.statusCode))
			}
		}()

		next.ServeHTTP(wrapped, r.WithContext(ctx))
	})
}
