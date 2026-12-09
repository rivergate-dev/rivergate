package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	dynamiccredentials "github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	dynamicregistry "github.com/rivergate-dev/rivergate/internal/anubis/dynamic/registry"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/anubis/secrets"
	"github.com/rivergate-dev/rivergate/internal/anubis/signing"
	"github.com/rivergate-dev/rivergate/internal/horus"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/cache"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/logging"
	"github.com/rivergate-dev/rivergate/internal/platform/recovery"
	"github.com/rivergate-dev/rivergate/internal/server"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.Redis.Addr == "" {
		return errors.New("REDIS_ADDR is required for the API process")
	}
	rootKeys, closeRootKeys, err := keyprovider.LoadConfigured(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer closeRootKeys()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	telemetry, err := observability.New(ctx, "rivergate-api", slog.Default())
	if err != nil {
		return errors.New("configure API telemetry")
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
		defer cancel()
		if err := telemetry.Shutdown(shutdownCtx); err != nil {
			slog.Error("flush API telemetry before shutdown")
		}
	}()
	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	db, err := postgres.NewPool(ctx, cfg.Database, telemetry.PGXTracer())
	if err != nil {
		return errors.New("configure PostgreSQL connection pool")
	}
	defer db.Close()
	cache := redispool.New(cfg.Redis)
	cache.Instrument(telemetry.RedisHook())
	telemetry.SetPoolStats(db, cache)
	defer func() {
		if err := cache.Close(); err != nil {
			logger.Error("close Redis client", "error", err)
		}
	}()
	auditStore, err := audit.NewPostgresStore(db)
	if err != nil {
		return errors.New("configure durable audit store")
	}
	identityStore, err := identity.NewStore(db, auditStore)
	if err != nil {
		return errors.New("configure identity store")
	}
	keyService, err := keymanagement.NewService(db, rootKeys, auditStore)
	if err != nil {
		return errors.New("configure key management")
	}
	if err := keyService.EnsureRootKeyState(ctx); err != nil {
		return errors.New("validate configured root key")
	}
	signingService, err := signing.NewService(db, keyService, auditStore, identityStore)
	if err != nil {
		return errors.New("configure ANUBIS signing service")
	}
	auth, err := identity.NewAuthHandler(ctx, cfg, db, cache, rootKeys)
	if err != nil {
		return errors.New("configure human authentication")
	}
	dynamicService, err := dynamiccredentials.NewService(db, keyService, auditStore,
		func(providerConfig dynamiccredentials.ProviderConfig) (dynamiccredentials.Provider, error) {
			return dynamicregistry.New(providerConfig)
		}, cfg.Environment == "development" || cfg.Environment == "test", cfg.DynamicCredentialAllowedTargets)
	if err != nil {
		return errors.New("configure dynamic credential service")
	}
	secretService, err := secrets.NewService(db, auditStore, identityStore, keyService, dynamicService, cfg.AnubisCryptoMode)
	if err != nil {
		return errors.New("configure secret service")
	}
	horusService, err := horus.NewService(db, identityStore, signingService, auditStore, secretService, cfg.PublicBaseURL)
	if err != nil {
		return errors.New("configure HORUS certificate service")
	}
	secretAPI, err := secrets.NewHandler(secretService, identityStore)
	if err != nil {
		return errors.New("configure secret API")
	}
	horusAPI, err := horus.NewHandler(horusService, identityStore)
	if err != nil {
		return errors.New("configure HORUS API")
	}
	recoveryService, err := recovery.NewService(db, auditStore, cfg, rootKeys)
	if err != nil {
		return errors.New("configure platform recovery service")
	}
	defer recoveryService.Close()
	recoveryAPI, err := recovery.NewHandler(recoveryService)
	if err != nil {
		return errors.New("configure platform recovery API")
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           server.NewHandler(logger, db, cache, auth, secretAPI, horusAPI, recoveryAPI, telemetry, cfg.WorkerHealthURL),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout.Std(),
		ReadTimeout:       cfg.ReadTimeout.Std(),
		WriteTimeout:      cfg.WriteTimeout.Std(),
		IdleTimeout:       cfg.IdleTimeout.Std(),
	}
	var metricsServer *http.Server
	if cfg.MetricsAddr != "" {
		metricsServer = telemetry.MetricsServer(cfg.MetricsAddr)
	} else {
		telemetry.SetMetricsEnabled(false)
	}
	serveErr := make(chan error, 1)
	go func() {
		logger.Info("API server starting", "address", cfg.HTTPAddr, "environment", cfg.Environment)
		serveErr <- httpServer.ListenAndServe()
	}()
	if metricsServer != nil {
		go func() {
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				telemetry.SetMetricsEnabled(false)
				logger.Error("API metrics endpoint stopped")
			}
		}()
	}
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
		defer cancel()
		if metricsServer != nil {
			if err := metricsServer.Shutdown(shutdownCtx); err != nil {
				logger.Error("API metrics endpoint shutdown failed")
			}
		}
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	case err := <-serveErr:
		if metricsServer != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
			defer cancel()
			_ = metricsServer.Shutdown(shutdownCtx)
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
