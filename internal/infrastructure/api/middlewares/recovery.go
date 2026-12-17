package middlewares

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"

	"github.com/percival-oidc/percival/internal/infrastructure/logging"
)

// RecoveryMiddleware turns a panic into a 500 and logs it with its stack.
// http.ErrAbortHandler is re-panicked: it is how net/http aborts a response on purpose.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rnv := recover()
			if rnv == nil {
				return
			}
			if rnv == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
				panic(rnv)
			}
			ctx := r.Context()
			logging.LoggerFromContext(ctx).ErrorContext(ctx, "panic recovered",
				slog.String("error", fmt.Sprint(rnv)),
				slog.String("stack", string(debug.Stack())),
			)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}
