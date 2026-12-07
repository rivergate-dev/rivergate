package main

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/logging"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func main() {
	if err := run(); err != nil {
		slog.Error("migration command failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		return err
	}
	logger.Info("database migrations applied")
	return nil
}
