package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/platform/cache"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/logging"
	"github.com/rivergate-dev/rivergate/internal/worker"
)

func main() {
	if err := run(); err != nil {
		slog.Error("worker stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.Redis.Addr == "" {
		return errors.New("REDIS_ADDR is required for the worker process")
	}
	if cfg.AuditSigningKeyFile == "" {
		return errors.New("AUDIT_SIGNING_KEY_FILE is required for the worker process")
	}
	if cfg.RootKeyDir == "" {
		return errors.New("ROOT_KEY_DIR is required for the worker process")
	}
	rootKeys, err := keyprovider.LoadLocalKeyring(cfg.RootKeyDir)
	if err != nil {
		return err
	}
	defer rootKeys.Close()
	auditSigner, err := signing.Load(cfg.AuditSigningKeyFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	telemetry, err := observability.New(ctx, "rivergate-worker", slog.Default())
	if err != nil {
		return errors.New("configure worker telemetry")
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
		defer cancel()
		if err := telemetry.Shutdown(shutdownCtx); err != nil {
			slog.Error("flush worker telemetry before shutdown")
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
	return worker.Run(ctx, logger, db, cache, cfg.WorkerHealthAddr, cfg, auditSigner, rootKeys, telemetry)
}
