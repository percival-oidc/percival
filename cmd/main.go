package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/percival-oidc/percival/internal/infrastructure/api"
	"github.com/percival-oidc/percival/internal/infrastructure/config"
	"github.com/percival-oidc/percival/internal/infrastructure/logging"
	"github.com/percival-oidc/percival/internal/oidc"
	"github.com/percival-oidc/percival/internal/oidc/jose"
	"github.com/percival-oidc/percival/internal/oidc/provider"
)

func main() {
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadConfig()
	if err != nil {
		slog.Error("failed to load config", slog.Any("error", err))
		return err
	}
	logger := logging.NewLogger(logging.LogConfig{Level: cfg.LogLevel, Format: cfg.LogFormat})

	providerCfg, err := config.LoadProviderConfig(cfg.ConfigFile, cfg.Port)
	if err != nil {
		logger.Error("failed to load provider config", slog.Any("error", err))
		return err
	}
	signer, err := jose.NewSigner(providerCfg.SigningKeyPEM)
	if err != nil {
		logger.Error("failed to load signing key", slog.Any("error", err))
		return err
	}
	p := provider.New(providerCfg, signer)

	srv := api.New(cfg, logger)
	oidc.RegisterHTTPRoutes(srv, p)

	startErr := make(chan error, 1)
	go func() { startErr <- srv.Start() }()

	logger.Info("OIDC provider started",
		slog.String("issuer", providerCfg.Issuer),
		slog.Int("users", len(providerCfg.Users)),
		slog.Int("clients", len(providerCfg.Clients)),
		slog.Bool("permissive", p.Permissive()),
	)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-startErr:
		logger.Error("Failed to start server", slog.Any("error", err))
		return err
	case <-quit:
	}
	logger.Info("Received shutdown signal")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("Server forced to shutdown", slog.Any("error", err))
		return err
	}
	logger.Info("Server exited gracefully")
	return nil
}
