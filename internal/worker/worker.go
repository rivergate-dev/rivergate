package worker

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

// Run provides the worker lifecycle, health surface, and signed audit checkpoints.
func Run(ctx context.Context, logger *slog.Logger, database *pgxpool.Pool, redis httpx.Dependency, healthAddr string, cfg config.Config, signer signing.Signer) error {
	checkpointStore, err := audit.NewCheckpointStore(database)
	if err != nil {
		return err
	}
	if signer == nil {
		return errors.New("audit checkpoint signer is required")
	}
	server := &http.Server{
		Addr:              healthAddr,
		Handler:           httpx.HealthHandler{Database: database, Redis: redis}.Router(logger),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout.Std(),
		ReadTimeout:       cfg.ReadTimeout.Std(),
		WriteTimeout:      cfg.WriteTimeout.Std(),
		IdleTimeout:       cfg.IdleTimeout.Std(),
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	workerCtx, cancelWorker := context.WithCancel(ctx)
	checkpointDone := make(chan struct{})
	go func() {
		defer close(checkpointDone)
		if err := audit.RunCheckpoints(workerCtx, checkpointStore, signer, cfg.AuditCheckpointInterval.Std(), func(err error) {
			logger.Error("audit checkpoint pass failed", "error", err)
		}); err != nil {
			logger.Error("audit checkpoint runner stopped", "error", err)
		}
	}()
	defer func() {
		cancelWorker()
		<-checkpointDone
	}()
	logger.Info("worker process started", "job_handlers", 0, "audit_checkpoints", true)
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	case err := <-serveErr:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}
