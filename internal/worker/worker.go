package worker

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/dynamiccredentials"
	postgrescredentials "github.com/rivergate-dev/rivergate/internal/dynamiccredentials/postgres"
	"github.com/rivergate-dev/rivergate/internal/keymanagement"
	"github.com/rivergate-dev/rivergate/internal/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
	"github.com/rivergate-dev/rivergate/internal/secrets"
)

// Run provides the worker lifecycle, health surface, and signed audit checkpoints.
func Run(ctx context.Context, logger *slog.Logger, database *pgxpool.Pool, redis httpx.Dependency, healthAddr string, cfg config.Config, signer signing.Signer, root keyprovider.Provider) error {
	checkpointStore, err := audit.NewCheckpointStore(database)
	if err != nil {
		return err
	}
	auditStore, err := audit.NewPostgresStore(database)
	if err != nil {
		return err
	}
	if signer == nil || root == nil {
		return errors.New("audit checkpoint signer and root key provider are required")
	}
	keyService, err := keymanagement.NewService(database, root, auditStore)
	if err != nil {
		return err
	}
	if err := keyService.EnsureRootKeyState(ctx); err != nil {
		return errors.New("validate configured root key")
	}
	dynamicService, err := dynamiccredentials.NewService(database, keyService, auditStore,
		func(providerConfig dynamiccredentials.ProviderConfig) (dynamiccredentials.Provider, error) {
			return postgrescredentials.New(postgrescredentials.Config{DSN: providerConfig.DSN,
				AllowInsecureDevelopment: providerConfig.AllowInsecureDevelopment,
				AllowedTargets:           providerConfig.AllowedTargets})
		}, cfg.Environment == "development" || cfg.Environment == "test", cfg.DynamicCredentialAllowedTargets)
	if err != nil {
		return err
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
	rotationDone := make(chan struct{})
	hierarchyDone := make(chan struct{})
	dynamicDone := make(chan struct{})
	secretRotationDone := make(chan struct{})
	go func() {
		defer close(checkpointDone)
		if err := audit.RunCheckpoints(workerCtx, checkpointStore, signer, cfg.AuditCheckpointInterval.Std(), func(err error) {
			logger.Error("audit checkpoint pass failed", "error", err)
		}); err != nil {
			logger.Error("audit checkpoint runner stopped", "error", err)
		}
	}()
	go func() {
		defer close(rotationDone)
		if err := keyService.RunProjectKeyRotations(workerCtx, 2*time.Second, func(err error) {
			logger.Error("project key rotation batch failed", "error", err)
		}); err != nil {
			logger.Error("project key rotation runner stopped", "error", err)
		}
	}()
	go func() {
		defer close(hierarchyDone)
		if err := keyService.RunKeyHierarchyRotations(workerCtx, 2*time.Second, func(err error) {
			logger.Error("key hierarchy rotation batch failed", "error", err)
		}); err != nil {
			logger.Error("key hierarchy rotation runner stopped", "error", err)
		}
	}()
	go func() {
		defer close(dynamicDone)
		if err := dynamicService.RunLeaseExpiryWorker(workerCtx, 2*time.Second, func(err error) {
			logger.Error("dynamic credential lease expiry pass failed", "error", err)
		}); err != nil {
			logger.Error("dynamic credential lease expiry runner stopped", "error", err)
		}
	}()
	go func() {
		defer close(secretRotationDone)
		if err := secrets.RunSecretRotationScheduler(workerCtx, database, auditStore, time.Minute, func(err error) {
			logger.Error("scheduled secret rotation pass failed", "error", err)
		}); err != nil {
			logger.Error("scheduled secret rotation runner stopped", "error", err)
		}
	}()
	defer func() {
		cancelWorker()
		<-checkpointDone
		<-rotationDone
		<-hierarchyDone
		<-dynamicDone
		<-secretRotationDone
	}()
	logger.Info("worker process started", "project_key_rotation", true, "key_hierarchy_rotation", true,
		"dynamic_credential_expiry", true, "secret_rotation_scheduler", true, "audit_checkpoints", true)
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
