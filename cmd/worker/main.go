package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/rivergate-dev/rivergate/internal/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/logging"
	"github.com/rivergate-dev/rivergate/internal/platform/postgres"
	"github.com/rivergate-dev/rivergate/internal/platform/redispool"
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
	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		return errors.New("configure PostgreSQL connection pool")
	}
	defer db.Close()
	cache := redispool.New(cfg.Redis)
	defer func() {
		if err := cache.Close(); err != nil {
			logger.Error("close Redis client", "error", err)
		}
	}()
	return worker.Run(ctx, logger, db, cache, cfg.WorkerHealthAddr, cfg, auditSigner, rootKeys)
}
