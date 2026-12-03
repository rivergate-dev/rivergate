package worker

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

// Run provides the worker process lifecycle and health surface. No job handlers
// are registered in Phase 1; durable jobs arrive in a later milestone.
func Run(ctx context.Context, logger *slog.Logger, database, redis httpx.Dependency, healthAddr string, cfg config.Config) error {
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
	logger.Info("worker process started", "job_handlers", 0)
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
