package logging

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// CtxLoggerKey keeps the request logger in the context (see middlewares.LoggingMiddleware).
type CtxLoggerKey struct{}

// LoggerFromContext returns the request logger, or the default one.
func LoggerFromContext(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(CtxLoggerKey{}).(*slog.Logger); ok {
		return l
	}
	return slog.Default()
}

type LogConfig struct {
	Level  string
	Format string
}

// NewLogger builds a logger that writes to stdout as json or text.
func NewLogger(config LogConfig) *slog.Logger {
	opts := &slog.HandlerOptions{Level: parseLogLevel(config.Level)}
	switch config.Format {
	case "text":
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	case "json":
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	default:
		fmt.Fprintf(os.Stderr, "Unsupported log format %q, falling back to JSON\n", config.Format)
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToUpper(level) {
	case "DEBUG":
		return slog.LevelDebug
	case "INFO":
		return slog.LevelInfo
	case "WARN":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		fmt.Fprintf(os.Stderr, "Unknown log level %q, falling back to INFO\n", level)
		return slog.LevelInfo
	}
}
