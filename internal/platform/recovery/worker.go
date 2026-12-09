package recovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	cryptography "github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	keymanagement "github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
	postgres "github.com/rivergate-dev/rivergate/internal/platform/database"
)

type publicKeyProvider interface{ PublicKey() ed25519.PublicKey }

func (s *Service) SetAuditSigner(signer signing.Signer) {
	if source, ok := signer.(publicKeyProvider); ok {
		s.auditPublicKey = append(ed25519.PublicKey(nil), source.PublicKey()...)
		s.auditKeyID = signer.KeyID()
	}
}

func (s *Service) Run(ctx context.Context) error {
	if !s.Enabled() {
		<-ctx.Done()
		return nil
	}
	if s.pgDump == "" || s.pgRestore == "" {
		return errors.New("platform backup worker requires pg_dump and pg_restore")
	}
	_, _ = s.pool.Exec(ctx, `UPDATE platform_recovery_jobs SET status='failed',error_code='worker_interrupted',completed_at=now()
		WHERE status='running' AND started_at < now()-interval '6 hours'`)
	_, _ = s.pool.Exec(ctx, `UPDATE platform_restore_exercises SET status='failed',completed_at=now()
		WHERE status='running' AND started_at < now()-interval '6 hours'`)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.enqueueScheduled(ctx); err != nil && !errors.Is(err, context.Canceled) {
			// The next tick retries schedule bookkeeping; details stay out of logs.
		}
		if err := s.runOne(ctx); err != nil && !errors.Is(err, context.Canceled) {
			// A failed job stores a bounded error code in its durable catalog row.
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s *Service) enqueueScheduled(ctx context.Context) error {
	if !s.Enabled() {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, backupScheduleLockID).Scan(&locked); err != nil || !locked {
		return err
	}
	var needed bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(
		SELECT 1 FROM platform_recovery_jobs WHERE job_type='backup' AND status IN ('queued','running')
	) AND NOT EXISTS(
		SELECT 1 FROM platform_backups WHERE status='ready' AND created_at > now()-$1::interval
	) AND NOT EXISTS(
		SELECT 1 FROM platform_recovery_jobs WHERE job_type='backup' AND status='failed' AND created_at > now()-$1::interval
	)`, s.cfg.PlatformBackupInterval.Std().String()).Scan(&needed); err != nil || !needed {
		return err
	}
	jobID, err := randomID()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO platform_recovery_jobs(job_id,job_type,requested_by,status)
		VALUES($1,'backup','platform-scheduler','queued')`, jobID); err != nil {
		return err
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: systemAuditOrganization, ActorType: "platform-worker", ActorID: "rivergate-worker",
		Action: "platform.backup.schedule", ResourceType: "platform-recovery-job", ResourceID: jobID, Outcome: "success", RequestID: jobID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) runOne(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var job Job
	err = tx.QueryRow(ctx, `SELECT job_id,job_type,COALESCE(backup_id,''),requested_by FROM platform_recovery_jobs
		WHERE status='queued' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&job.ID, &job.Type, &job.BackupID, &job.RequestedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_recovery_jobs SET status='running',started_at=now() WHERE job_id=$1`, job.ID); err != nil {
		return err
	}
	if job.Type == "restore_test" {
		if _, err := tx.Exec(ctx, `INSERT INTO platform_restore_exercises(exercise_id,job_id,backup_id,target_database,status)
			VALUES($1,$2,$3,$4,'running')`, job.ID, job.ID, job.BackupID, s.cfg.PlatformRestoreDatabase); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	started := time.Now()
	jobCtx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	var result any
	var runErr error
	switch job.Type {
	case "backup":
		result, runErr = s.createBackup(jobCtx, job)
	case "verify":
		result, runErr = s.verifyBackup(jobCtx, job.BackupID)
	case "restore_test":
		result, runErr = s.restoreExercise(jobCtx, job)
	default:
		runErr = errors.New("unknown platform recovery job")
	}
	errorCode := ""
	status := "completed"
	if runErr != nil {
		status, errorCode = "failed", boundedErrorCode(job.Type, runErr)
		result = map[string]any{"message": "The requested recovery operation failed. Review service logs and recovery dependencies."}
	}
	resultJSON, _ := json.Marshal(result)
	finishCtx, finishCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer finishCancel()
	_, finishErr := s.pool.Exec(finishCtx, `UPDATE platform_recovery_jobs SET status=$2,error_code=NULLIF($3,''),result=$4,completed_at=now() WHERE job_id=$1`, job.ID, status, errorCode, resultJSON)
	if finishErr != nil {
		return finishErr
	}
	if job.Type == "restore_test" {
		restoreStatus := "passed"
		if runErr != nil {
			restoreStatus = "failed"
		}
		_, _ = s.pool.Exec(finishCtx, `UPDATE platform_restore_exercises SET status=$2,report=$3,completed_at=now() WHERE exercise_id=$1`, job.ID, restoreStatus, resultJSON)
	}
	outcome := "success"
	if runErr != nil {
		outcome = "failure"
	}
	auditErr := s.appendWorkerAudit(finishCtx, job, outcome)
	if s.jobObserver != nil {
		s.jobObserver("platform_recovery", time.Since(started), runErr == nil && finishErr == nil && auditErr == nil, errors.Join(runErr, finishErr, auditErr))
	}
	return errors.Join(runErr, finishErr, auditErr)
}

func boundedErrorCode(kind string, err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return kind + "_timeout"
	}
	switch kind {
	case "backup", "verify", "restore_test":
		return kind + "_failed"
	default:
		return "recovery_failed"
	}
}

func (s *Service) appendWorkerAudit(ctx context.Context, job Job, outcome string) error {
	return s.audit.Append(ctx, audit.Event{Organization: systemAuditOrganization, ActorType: "platform-worker", ActorID: "rivergate-worker",
		Action: "platform.recovery." + strings.ReplaceAll(job.Type, "_", ".") + ".complete", ResourceType: "platform-recovery-job", ResourceID: job.ID, Outcome: outcome, RequestID: job.ID})
}

func (s *Service) createBackup(ctx context.Context, job Job) (map[string]any, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	passFile, err := s.makePassFile(s.cfg.Database.Name)
	if err != nil {
		return nil, err
	}
	defer os.Remove(passFile)
	databaseTemp, err := os.CreateTemp(s.cfg.PlatformBackupDir, ".database-*.enc.tmp")
	if err != nil {
		return nil, errors.New("create encrypted backup destination")
	}
	databaseTempName := databaseTemp.Name()
	databaseFinal := filepath.Join(s.cfg.PlatformBackupDir, id+".database.enc")
	defer func() { _ = databaseTemp.Close(); _ = os.Remove(databaseTempName) }()
	if err := databaseTemp.Chmod(0o600); err != nil {
		return nil, errors.New("protect encrypted backup destination")
	}
	databaseHash, databaseCipherHash := sha256.New(), sha256.New()
	command := exec.CommandContext(ctx, s.pgDump, "--format=custom", "--no-owner", "--no-privileges", "--compress=6")
	command.Env = s.pgEnvironment(s.cfg.Database.Name, passFile)
	command.Stderr = io.Discard
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, errors.New("start PostgreSQL backup stream")
	}
	if err := command.Start(); err != nil {
		return nil, errors.New("start PostgreSQL backup tool")
	}
	databaseBytes, encryptErr := encryptStream(io.TeeReader(stdout, databaseHash), io.MultiWriter(databaseTemp, databaseCipherHash), s.key, "database:"+id)
	if encryptErr != nil {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		_ = command.Wait()
		return nil, encryptErr
	}
	if err := command.Wait(); err != nil {
		return nil, errors.New("PostgreSQL backup command failed")
	}
	if err := databaseTemp.Sync(); err != nil {
		return nil, errors.New("sync encrypted backup")
	}
	if err := databaseTemp.Close(); err != nil {
		return nil, errors.New("close encrypted backup")
	}
	if err := os.Rename(databaseTempName, databaseFinal); err != nil {
		return nil, errors.New("publish encrypted backup")
	}
	keepDatabase := false
	defer func() {
		if !keepDatabase {
			_ = os.Remove(databaseFinal)
		}
	}()

	configuration, err := s.safeConfiguration()
	if err != nil {
		return nil, errors.New("encode recoverable deployment configuration")
	}
	configHash := sha256.Sum256(configuration)
	configFinal := filepath.Join(s.cfg.PlatformBackupDir, id+".config.enc")
	configHashCipher, configCipherBytes, err := encryptFileBytes(configFinal, configuration, s.key, "configuration:"+id)
	if err != nil {
		return nil, err
	}
	keepConfig := false
	defer func() {
		if !keepConfig {
			_ = os.Remove(configFinal)
		}
	}()
	manifest, err := s.backupManifest(ctx, id, hex.EncodeToString(databaseHash.Sum(nil)), hex.EncodeToString(databaseCipherHash.Sum(nil)),
		hex.EncodeToString(configHash[:]), databaseBytes, int64(len(configuration)))
	if err != nil {
		return nil, errors.New("collect recovery manifest metadata")
	}
	manifest.ConfigurationCipherSHA256 = configHashCipher
	manifest.ConfigurationCipherBytes = configCipherBytes
	canonical, err := manifestPayload(manifest)
	if err != nil {
		return nil, err
	}
	manifest.MAC = manifestMAC(s.key, canonical)
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, errors.New("encode backup manifest")
	}
	manifestFinal := filepath.Join(s.cfg.PlatformBackupDir, id+".manifest.json")
	if err := writeProtectedFile(manifestFinal, manifestJSON); err != nil {
		return nil, err
	}
	manifestForDB, _ := json.Marshal(manifest)
	var encryptedBytes int64
	if stat, err := os.Stat(databaseFinal); err == nil {
		encryptedBytes += stat.Size()
	}
	if stat, err := os.Stat(configFinal); err == nil {
		encryptedBytes += stat.Size()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		_ = os.Remove(manifestFinal)
		return nil, errors.New("save backup catalog")
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE platform_recovery_jobs SET backup_id=$2 WHERE job_id=$1`, job.ID, id); err != nil {
		_ = os.Remove(manifestFinal)
		return nil, errors.New("save backup catalog")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO platform_backups(backup_id,job_id,status,database_file,config_file,manifest,encrypted_bytes)
		VALUES($1,$2,'ready',$3,$4,$5,$6)`, id, job.ID, filepath.Base(databaseFinal), filepath.Base(configFinal), manifestForDB, encryptedBytes); err != nil {
		_ = os.Remove(manifestFinal)
		return nil, errors.New("save backup catalog")
	}
	if err := tx.Commit(ctx); err != nil {
		_ = os.Remove(manifestFinal)
		return nil, errors.New("commit backup catalog")
	}
	keepDatabase, keepConfig = true, true
	s.applyRetention(ctx)
	return map[string]any{"backup_id": id, "encrypted_bytes": encryptedBytes, "manifest": manifest}, nil
}

func (s *Service) verifyBackup(ctx context.Context, id string) (map[string]any, error) {
	backup, err := s.loadBackup(ctx, id)
	if err != nil {
		return nil, err
	}
	manifestPath := filepath.Join(s.cfg.PlatformBackupDir, id+".manifest.json")
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Mode()&os.ModeSymlink != 0 ||
		manifestInfo.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(manifestInfo) {
		return nil, errors.New("backup manifest is unavailable or unsafe")
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, errors.New("backup manifest is unavailable")
	}
	var diskManifest Manifest
	if json.Unmarshal(manifestBytes, &diskManifest) != nil || diskManifest.BackupID != id {
		return nil, errors.New("backup manifest is invalid")
	}
	canonical, err := manifestPayload(diskManifest)
	if err != nil || !verifyManifestMAC(s.key, canonical, diskManifest.MAC) {
		return nil, errors.New("backup manifest authentication failed")
	}
	if !manifestsEqual(diskManifest, backup.Manifest) {
		return nil, errors.New("backup catalog does not match the authenticated manifest")
	}
	databasePath, configPath := filepath.Join(s.cfg.PlatformBackupDir, id+".database.enc"), filepath.Join(s.cfg.PlatformBackupDir, id+".config.enc")
	databasePlain, err := decryptToTemp(ctx, s.cfg.PlatformBackupDir, databasePath, s.key, "database:"+id)
	if err != nil {
		return nil, err
	}
	defer os.Remove(databasePlain)
	if err := verifyFileHash(databasePath, backup.Manifest.DatabaseCipherSHA256); err != nil {
		return nil, err
	}
	if err := verifyFileHash(databasePlain, backup.Manifest.DatabaseSHA256); err != nil {
		return nil, errors.New("database backup plaintext digest verification failed")
	}
	if err := verifyFileHash(configPath, backup.Manifest.ConfigurationCipherSHA256); err != nil {
		return nil, err
	}
	configurationPlain, err := decryptToTemp(ctx, s.cfg.PlatformBackupDir, configPath, s.key, "configuration:"+id)
	if err != nil {
		return nil, err
	}
	defer os.Remove(configurationPlain)
	if err := verifyFileHash(configurationPlain, backup.Manifest.ConfigurationSHA256); err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, s.pgRestore, "--list", databasePlain)
	command.Stderr, command.Stdout = io.Discard, io.Discard
	if err := command.Run(); err != nil {
		return nil, errors.New("PostgreSQL archive integrity check failed")
	}
	if _, err := s.pool.Exec(ctx, `UPDATE platform_backups SET verified_at=now(),status='ready' WHERE backup_id=$1`, id); err != nil {
		return nil, errors.New("record backup verification")
	}
	return map[string]any{"backup_id": id, "verified": true, "database_archive": "valid", "configuration_archive": "valid", "manifest": "authenticated"}, nil
}

func (s *Service) restoreExercise(ctx context.Context, job Job) (map[string]any, error) {
	if s.cfg.PlatformRestoreDatabase == "" || s.cfg.PlatformRestoreDatabase == s.cfg.Database.Name {
		return nil, errors.New("isolated restore target is not configured")
	}
	if _, err := s.verifyBackup(ctx, job.BackupID); err != nil {
		return nil, err
	}
	backup, err := s.loadBackup(ctx, job.BackupID)
	if err != nil {
		return nil, err
	}
	archivePath := filepath.Join(s.cfg.PlatformBackupDir, job.BackupID+".database.enc")
	plainPath, err := decryptToTemp(ctx, s.cfg.PlatformBackupDir, archivePath, s.key, "database:"+job.BackupID)
	if err != nil {
		return nil, err
	}
	defer os.Remove(plainPath)
	passFile, err := s.makePassFile(s.cfg.PlatformRestoreDatabase)
	if err != nil {
		return nil, err
	}
	defer os.Remove(passFile)

	targetConfig := s.cfg.Database
	targetConfig.Name = s.cfg.PlatformRestoreDatabase
	targetPool, err := postgres.NewPool(ctx, targetConfig)
	if err != nil {
		return nil, errors.New("connect to isolated restore database")
	}
	defer targetPool.Close()
	if err := ensureEmptyRestoreDatabase(ctx, targetPool); err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, s.pgRestore, "--exit-on-error", "--no-owner", "--no-privileges", "--dbname", s.cfg.PlatformRestoreDatabase, plainPath)
	command.Env = s.pgEnvironment(s.cfg.PlatformRestoreDatabase, passFile)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Run(); err != nil {
		return nil, errors.New("PostgreSQL restore command failed")
	}
	return verifyRestoredDatabase(ctx, targetPool, backup.Manifest, s.root, s.auditPublicKey, s.auditKeyID)
}

type restoreReport struct {
	SchemaVersion                int64 `json:"schema_version"`
	Organizations                int64 `json:"organizations"`
	Projects                     int64 `json:"projects"`
	SecretVersions               int64 `json:"secret_versions"`
	KeyRecords                   int64 `json:"key_records"`
	CertificateAuthorities       int64 `json:"certificate_authorities"`
	Certificates                 int64 `json:"certificates"`
	AuditChainsVerified          int64 `json:"audit_chains_verified"`
	SignedCheckpointsVerified    int64 `json:"signed_checkpoints_verified"`
	ProjectKeySampleVerified     bool  `json:"project_key_sample_verified"`
	SecretEnvelopeSampleVerified bool  `json:"secret_envelope_sample_verified"`
}

func verifyRestoredDatabase(ctx context.Context, pool *pgxpool.Pool, manifest Manifest, root keyprovider.Provider, auditPublic ed25519.PublicKey, auditKeyID string) (map[string]any, error) {
	var report restoreReport
	if err := pool.QueryRow(ctx, `SELECT COALESCE(max(version),0) FROM schema_migrations`).Scan(&report.SchemaVersion); err != nil || report.SchemaVersion < manifest.SchemaVersion {
		return nil, errors.New("restored schema version does not meet the backup manifest")
	}
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations),(SELECT count(*) FROM projects),
		(SELECT count(*) FROM secret_versions),(SELECT count(*) FROM key_records),
		(SELECT count(*) FROM horus_certificate_authorities),(SELECT count(*) FROM horus_certificates)`).Scan(&report.Organizations,
		&report.Projects, &report.SecretVersions, &report.KeyRecords, &report.CertificateAuthorities, &report.Certificates); err != nil {
		return nil, errors.New("read restored recovery inventory")
	}
	auditStore, err := audit.NewPostgresStore(pool)
	if err != nil {
		return nil, errors.New("configure restored audit verification")
	}
	rows, err := pool.Query(ctx, `SELECT organization_id FROM audit_heads ORDER BY organization_id`)
	if err != nil {
		return nil, errors.New("read restored audit organizations")
	}
	var organizations []string
	for rows.Next() {
		var organization string
		if err := rows.Scan(&organization); err != nil {
			rows.Close()
			return nil, errors.New("read restored audit organization")
		}
		organizations = append(organizations, organization)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errors.New("read restored audit organizations")
	}
	rows.Close()
	for _, organization := range organizations {
		if err := auditStore.VerifyOrganization(ctx, organization); err != nil {
			return nil, errors.New("restored audit chain verification failed")
		}
		report.AuditChainsVerified++
	}
	checkpoints, err := pool.Query(ctx, `SELECT organization_id,sequence,head_hash,signer_key_id,signed_at,canonical_checkpoint,signature FROM audit_checkpoints ORDER BY organization_id,sequence`)
	if err != nil {
		return nil, errors.New("read restored audit checkpoints")
	}
	for checkpoints.Next() {
		var organization, keyID string
		var sequence int64
		var head, canonical, signature []byte
		var signedAt time.Time
		if err := checkpoints.Scan(&organization, &sequence, &head, &keyID, &signedAt, &canonical, &signature); err != nil {
			checkpoints.Close()
			return nil, errors.New("read restored audit checkpoint")
		}
		if len(auditPublic) != ed25519.PublicKeySize || keyID != auditKeyID || audit.VerifyCheckpoint(auditPublic, organization, sequence, head, keyID, signedAt, canonical, signature) != nil {
			checkpoints.Close()
			return nil, errors.New("restored signed audit checkpoint cannot be verified with the configured trust key")
		}
		report.SignedCheckpointsVerified++
	}
	if err := checkpoints.Err(); err != nil {
		checkpoints.Close()
		return nil, errors.New("read restored audit checkpoints")
	}
	checkpoints.Close()
	var projectKeyCount int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM key_records WHERE key_type='project_key' AND status<>'revoked'`).Scan(&projectKeyCount); err != nil {
		return nil, errors.New("read restored key inventory")
	}
	if projectKeyCount > 0 {
		if root == nil {
			return nil, errors.New("root key provider is unavailable for restore verification")
		}
		keys, err := keymanagement.NewService(pool, root, auditStore)
		if err != nil {
			return nil, errors.New("configure restored key verification")
		}
		var organization, project, keyID string
		var keyVersion uint32
		err = pool.QueryRow(ctx, `SELECT organization_id,project_id,key_id,key_version FROM key_records
			WHERE key_type='project_key' AND status<>'revoked' ORDER BY created_at LIMIT 1`).Scan(&organization, &project, &keyID, &keyVersion)
		if err != nil || keys.WithProjectKeyVersion(ctx, organization, project, keymanagement.Reference{ID: keyID, Version: keyVersion}, func([]byte, keymanagement.Reference) error { return nil }) != nil {
			return nil, errors.New("restored project key hierarchy could not be unwrapped")
		}
		report.ProjectKeySampleVerified = true
		if report.SecretVersions > 0 {
			if err := verifySecretEnvelopeSample(ctx, pool, keys); err != nil {
				return nil, err
			}
			report.SecretEnvelopeSampleVerified = true
		}
	}
	return map[string]any{"status": "verified", "checks": report}, nil
}

func verifySecretEnvelopeSample(ctx context.Context, pool *pgxpool.Pool, keys *keymanagement.Service) error {
	var org, project, environment, secret, versionID, projectKeyID, dekID, algorithm string
	var projectKeyVersion, dekVersion int
	var format, aadVersion int
	var nonce, ciphertext, wrappedDEK []byte
	err := pool.QueryRow(ctx, `SELECT organization_id,project_id,environment_id,secret_id,version_id,project_key_id,project_key_version,
		dek_id,dek_version,envelope_format,aad_version,algorithm,nonce,ciphertext,wrapped_dek
		FROM secret_versions ORDER BY created_at LIMIT 1`).Scan(&org, &project, &environment, &secret, &versionID, &projectKeyID, &projectKeyVersion,
		&dekID, &dekVersion, &format, &aadVersion, &algorithm, &nonce, &ciphertext, &wrappedDEK)
	if err != nil {
		return errors.New("restored secret envelope sample is unavailable")
	}
	envelope := cryptography.Envelope{FormatVersion: uint16(format), AADVersion: uint16(aadVersion), Algorithm: algorithm, ProjectKeyID: projectKeyID,
		ProjectKeyVersion: uint32(projectKeyVersion), DEKID: dekID, DEKVersion: uint32(dekVersion), Nonce: nonce, Ciphertext: ciphertext, WrappedDEK: wrappedDEK}
	err = keys.WithProjectKeyVersion(ctx, org, project, keymanagement.Reference{ID: projectKeyID, Version: uint32(projectKeyVersion)}, func(projectKey []byte, ref keymanagement.Reference) error {
		plain, err := cryptography.Decrypt(envelope, cryptography.ResourceContext{OrganizationID: org, ProjectID: project, EnvironmentID: environment,
			SecretID: secret, VersionID: versionID, FormatVersion: uint16(format)}, projectKey, ref.ID, ref.Version)
		clear(plain)
		return err
	})
	if err != nil {
		return errors.New("restored secret envelope authentication failed")
	}
	return nil
}

func (s *Service) applyRetention(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `SELECT b.backup_id FROM platform_backups b WHERE b.status='ready'
		AND NOT EXISTS(SELECT 1 FROM platform_recovery_jobs j WHERE j.backup_id=b.backup_id AND j.status IN ('queued','running'))
		ORDER BY b.created_at DESC OFFSET $1`, s.cfg.PlatformBackupRetention)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return
	}
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `UPDATE platform_backups SET status='missing' WHERE backup_id=$1 AND status='ready'`, id); err != nil {
			_ = tx.Rollback(ctx)
			return
		}
		if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: systemAuditOrganization, ActorType: "platform-worker", ActorID: "rivergate-worker",
			Action: "platform.backup.retention", ResourceType: "platform-backup", ResourceID: id, Outcome: "expired", RequestID: id}); err != nil {
			_ = tx.Rollback(ctx)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return
	}
	for _, id := range ids {
		_ = os.Remove(filepath.Join(s.cfg.PlatformBackupDir, id+".database.enc"))
		_ = os.Remove(filepath.Join(s.cfg.PlatformBackupDir, id+".config.enc"))
		_ = os.Remove(filepath.Join(s.cfg.PlatformBackupDir, id+".manifest.json"))
	}
}

func encryptFileBytes(path string, value, key []byte, context string) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, errors.New("create encrypted configuration archive")
	}
	hash := sha256.New()
	count, encErr := encryptStream(bytes.NewReader(value), io.MultiWriter(f, hash), key, context)
	syncErr, closeErr := f.Sync(), f.Close()
	if err := errors.Join(encErr, syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return "", 0, errors.New("encrypt deployment configuration")
	}
	stat, err := os.Stat(path)
	if err != nil {
		_ = os.Remove(path)
		return "", 0, errors.New("read encrypted configuration size")
	}
	_ = count
	return hex.EncodeToString(hash.Sum(nil)), stat.Size(), nil
}

func writeProtectedFile(path string, value []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create authenticated backup manifest")
	}
	_, writeErr := f.Write(value)
	syncErr, closeErr := f.Sync(), f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return errors.New("write authenticated backup manifest")
	}
	return nil
}

func manifestPayload(manifest Manifest) ([]byte, error) {
	manifest.MAC = ""
	return json.Marshal(manifest)
}

func manifestsEqual(left, right Manifest) bool {
	a, _ := json.Marshal(left)
	b, _ := json.Marshal(right)
	return string(a) == string(b)
}

func decryptToTemp(ctx context.Context, directory, sourcePath string, key []byte, context string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	info, err := os.Lstat(sourcePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("encrypted recovery file is unavailable or unsafe")
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", errors.New("open encrypted recovery file")
	}
	defer source.Close()
	target, err := os.CreateTemp(directory, ".restore-plain-*")
	if err != nil {
		return "", errors.New("create protected restore workspace")
	}
	name := target.Name()
	if err := target.Chmod(0o600); err != nil {
		_ = target.Close()
		_ = os.Remove(name)
		return "", errors.New("protect restore workspace")
	}
	_, decErr := decryptStream(source, target, key, context)
	syncErr, closeErr := target.Sync(), target.Close()
	if err := errors.Join(decErr, syncErr, closeErr); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyFileHash(path, expected string) error {
	actual, err := fileHash(path)
	if err != nil || actual != expected {
		return errors.New("recovery file integrity check failed")
	}
	return nil
}
