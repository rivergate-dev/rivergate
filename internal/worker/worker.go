package worker

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	dynamicregistry "github.com/rivergate-dev/rivergate/internal/anubis/dynamic/registry"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/anubis/secrets"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
	"github.com/rivergate-dev/rivergate/internal/platform/recovery"
)

// Run provides the worker lifecycle, health surface, and signed audit checkpoints.
func Run(ctx context.Context, logger *slog.Logger, database *pgxpool.Pool, redis httpx.Dependency, healthAddr string, cfg config.Config, signer signing.Signer, root keyprovider.Provider, telemetry *observability.Telemetry) error {
	if telemetry == nil {
		return errors.New("worker telemetry is required")
	}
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
	recoveryService, err := recovery.NewService(database, auditStore, cfg, root)
	if err != nil {
		return errors.New("configure platform recovery worker")
	}
	defer recoveryService.Close()
	recoveryService.SetAuditSigner(signer)
	recoveryService.SetJobObserver(func(_ string, duration time.Duration, worked bool, err error) {
		telemetry.RecordJobPass("platform_recovery", duration, worked, err)
	})
	dynamicService, err := dynamiccredentials.NewService(database, keyService, auditStore,
		func(providerConfig dynamiccredentials.ProviderConfig) (dynamiccredentials.Provider, error) {
			return dynamicregistry.New(providerConfig)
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
	recoveryDone := make(chan struct{})
	requestRetentionDone := make(chan struct{})
	observeJob := func(kind string) func(time.Duration, bool, error) {
		return func(duration time.Duration, worked bool, err error) {
			telemetry.RecordJobPass(kind, duration, worked, err)
		}
	}
	go func() {
		defer close(checkpointDone)
		if err := audit.RunCheckpoints(workerCtx, checkpointStore, signer, cfg.AuditCheckpointInterval.Std(), func(err error) {
			logger.Error("background job pass failed", "job_kind", "audit_checkpoint")
		}, observeJob("audit_checkpoint")); err != nil {
			logger.Error("background job runner stopped", "job_kind", "audit_checkpoint")
		}
	}()
	go func() {
		defer close(rotationDone)
		if err := keyService.RunProjectKeyRotations(workerCtx, 2*time.Second, func(err error) {
			logger.Error("background job pass failed", "job_kind", "project_key_rotation")
		}, observeJob("project_key_rotation")); err != nil {
			logger.Error("background job runner stopped", "job_kind", "project_key_rotation")
		}
	}()
	go func() {
		defer close(hierarchyDone)
		if err := keyService.RunKeyHierarchyRotations(workerCtx, 2*time.Second, func(err error) {
			logger.Error("background job pass failed", "job_kind", "key_hierarchy_rotation")
		}, observeJob("key_hierarchy_rotation")); err != nil {
			logger.Error("background job runner stopped", "job_kind", "key_hierarchy_rotation")
		}
	}()
	go func() {
		defer close(dynamicDone)
		if err := dynamicService.RunLeaseExpiryWorker(workerCtx, 2*time.Second, func(err error) {
			logger.Error("background job pass failed", "job_kind", "dynamic_credential_expiry")
		}, observeJob("dynamic_credential_expiry")); err != nil {
			logger.Error("background job runner stopped", "job_kind", "dynamic_credential_expiry")
		}
	}()
	go func() {
		defer close(secretRotationDone)
		if err := secrets.RunSecretRotationScheduler(workerCtx, database, auditStore, time.Minute, func(err error) {
			logger.Error("background job pass failed", "job_kind", "secret_rotation_schedule")
		}, observeJob("secret_rotation_schedule")); err != nil {
			logger.Error("background job runner stopped", "job_kind", "secret_rotation_schedule")
		}
	}()
	go func() {
		defer close(recoveryDone)
		if err := recoveryService.Run(workerCtx); err != nil {
			logger.Error("platform recovery worker stopped")
		}
	}()
	go func() {
		defer close(requestRetentionDone)
		if err := observability.RunOrganizationRequestRetention(workerCtx, database); err != nil {
			logger.Error("OSIRIS request retention worker stopped")
		}
	}()
	defer func() {
		cancelWorker()
		<-checkpointDone
		<-rotationDone
		<-hierarchyDone
		<-dynamicDone
		<-secretRotationDone
		<-recoveryDone
		<-requestRetentionDone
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
