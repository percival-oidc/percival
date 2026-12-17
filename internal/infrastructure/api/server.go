package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/api/middlewares"
	"github.com/percival-oidc/percival/internal/infrastructure/config"
)

// Server is the HTTP server.
type Server struct {
	config     *config.Config
	logger     *slog.Logger
	router     *http.ServeMux
	handler    http.Handler
	httpServer *http.Server
}

// RouterProvider is what a domain needs to register its routes: a router that already
// carries the shared middleware. *Server implements it; domains depend on the interface
// rather than on *Server.
type RouterProvider interface {
	Router() *http.ServeMux
}

// New builds the server with its middleware and infrastructure routes (health checks).
// Domains register their routes by passing the server to their RegisterHTTPRoutes
// (see cmd/main.go).
func New(cfg *config.Config, logger *slog.Logger) *Server {
	rootMux := http.NewServeMux()
	router := http.NewServeMux()

	handler := http.Handler(router)
	handler = middlewares.RecoveryMiddleware(handler)
	handler = middlewares.CORSMiddleware(handler)
	handler = middlewares.LoggingMiddleware(logger, handler)

	RegisterInfraRoutes(rootMux)
	rootMux.Handle("/", handler)

	return &Server{config: cfg, logger: logger, router: router, handler: rootMux}
}

// Router returns the domain router: whatever is registered here goes through all the middleware.
func (s *Server) Router() *http.ServeMux {
	return s.router
}

// Start starts the HTTP server.
func (s *Server) Start() error {
	addr := fmt.Sprintf(":%d", s.config.Port)
	s.httpServer = &http.Server{
		Addr:           addr,
		Handler:        s.handler,
		ReadTimeout:    15 * time.Second,
		WriteTimeout:   15 * time.Second,
		MaxHeaderBytes: 1 << 20, // 1 MB
	}
	s.logger.Info("Starting server", slog.String("addr", addr))
	if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("failed to start server: %w", err)
	}
	return nil
}

// Shutdown stops the server, waiting for in-flight requests.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpServer == nil {
		return nil
	}
	if err := s.httpServer.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown failed: %w", err)
	}
	return nil
}

// Handler returns the full handler, with all the middleware.
func (s *Server) Handler() http.Handler {
	return s.handler
}
