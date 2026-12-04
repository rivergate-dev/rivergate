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
	"github.com/rivergate-dev/rivergate/internal/platform/observability"
	"github.com/rivergate-dev/rivergate/internal/secrets"
)

// Run provides the worker lifecycle, health surface, and signed audit checkpoints.
func Run(ctx context.Context, logger *slog.Logger, database *pgxpool.Pool, redis httpx.Dependency, healthAddr string, cfg config.Config, signer signing.Signer, root keyprovider.Provider) error {
	telemetry, err := observability.New(ctx, "rivergate-worker", logger)
	if err != nil {
		return errors.New("configure worker telemetry")
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
		defer cancel()
		if err := telemetry.Shutdown(shutdownCtx); err != nil {
			logger.Error("flush worker telemetry before shutdown")
		}
	}()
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
		Handler:           httpx.HealthHandler{Database: database, Redis: redis, Telemetry: telemetry}.Router(logger),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout.Std(),
		ReadTimeout:       cfg.ReadTimeout.Std(),
		WriteTimeout:      cfg.WriteTimeout.Std(),
		IdleTimeout:       cfg.IdleTimeout.Std(),
	}
	var metricsServer *http.Server
	if cfg.WorkerMetricsAddr != "" {
		metricsServer = telemetry.MetricsServer(cfg.WorkerMetricsAddr)
	} else {
		telemetry.SetMetricsEnabled(false)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	if metricsServer != nil {
		go func() {
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				telemetry.SetMetricsEnabled(false)
				logger.Error("worker metrics endpoint stopped")
			}
		}()
	}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	checkpointDone := make(chan struct{})
	rotationDone := make(chan struct{})
	hierarchyDone := make(chan struct{})
	dynamicDone := make(chan struct{})
	secretRotationDone := make(chan struct{})
	go func() {
		defer close(checkpointDone)
		if err := audit.RunCheckpoints(workerCtx, checkpointStore, signer, cfg.AuditCheckpointInterval.Std(), func(err error) {
			telemetry.RecordJobFailure("audit_checkpoint")
			logger.Error("background job pass failed", "job_kind", "audit_checkpoint")
		}); err != nil {
			logger.Error("background job runner stopped", "job_kind", "audit_checkpoint")
		}
	}()
	go func() {
		defer close(rotationDone)
		if err := keyService.RunProjectKeyRotations(workerCtx, 2*time.Second, func(err error) {
			telemetry.RecordJobFailure("project_key_rotation")
			logger.Error("background job pass failed", "job_kind", "project_key_rotation")
		}); err != nil {
			logger.Error("background job runner stopped", "job_kind", "project_key_rotation")
		}
	}()
	go func() {
		defer close(hierarchyDone)
		if err := keyService.RunKeyHierarchyRotations(workerCtx, 2*time.Second, func(err error) {
			telemetry.RecordJobFailure("key_hierarchy_rotation")
			logger.Error("background job pass failed", "job_kind", "key_hierarchy_rotation")
		}); err != nil {
			logger.Error("background job runner stopped", "job_kind", "key_hierarchy_rotation")
		}
	}()
	go func() {
		defer close(dynamicDone)
		if err := dynamicService.RunLeaseExpiryWorker(workerCtx, 2*time.Second, func(err error) {
			telemetry.RecordJobFailure("dynamic_credential_expiry")
			logger.Error("background job pass failed", "job_kind", "dynamic_credential_expiry")
		}); err != nil {
			logger.Error("background job runner stopped", "job_kind", "dynamic_credential_expiry")
		}
	}()
	go func() {
		defer close(secretRotationDone)
		if err := secrets.RunSecretRotationScheduler(workerCtx, database, auditStore, time.Minute, func(err error) {
			telemetry.RecordJobFailure("secret_rotation_schedule")
			logger.Error("background job pass failed", "job_kind", "secret_rotation_schedule")
		}); err != nil {
			logger.Error("background job runner stopped", "job_kind", "secret_rotation_schedule")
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
		if metricsServer != nil {
			if err := metricsServer.Shutdown(shutdownCtx); err != nil {
				logger.Error("worker metrics endpoint shutdown failed")
			}
		}
		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	case err := <-serveErr:
		if metricsServer != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
			defer cancel()
			_ = metricsServer.Shutdown(shutdownCtx)
		}
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}
