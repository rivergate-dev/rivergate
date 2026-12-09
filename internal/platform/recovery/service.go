package recovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
)

const systemAuditOrganization = "rivergate-system"

const (
	backupScheduleLockID  int64 = 593217411204
	restoreExerciseLockID int64 = 593217411205
)

type RootKeyReference struct {
	ID      string `json:"id"`
	Version uint32 `json:"version"`
}

type Manifest struct {
	FormatVersion             int                `json:"format_version"`
	BackupID                  string             `json:"backup_id"`
	CreatedAt                 time.Time          `json:"created_at"`
	DatabaseName              string             `json:"database_name"`
	SchemaVersion             int64              `json:"schema_version"`
	DatabaseSHA256            string             `json:"database_sha256"`
	DatabaseCipherSHA256      string             `json:"database_cipher_sha256"`
	DatabaseBytes             int64              `json:"database_bytes"`
	ConfigurationSHA256       string             `json:"configuration_sha256"`
	ConfigurationBytes        int64              `json:"configuration_bytes"`
	ConfigurationCipherSHA256 string             `json:"configuration_cipher_sha256"`
	ConfigurationCipherBytes  int64              `json:"configuration_cipher_bytes"`
	Encryption                string             `json:"encryption"`
	EncryptionKeyID           string             `json:"encryption_key_id"`
	RequiredRootKeys          []RootKeyReference `json:"required_root_keys"`
	AuditCheckpointCount      int64              `json:"audit_checkpoint_count"`
	AuditSignerKeyIDs         []string           `json:"audit_signer_key_ids"`
	Organizations             int64              `json:"organizations"`
	Projects                  int64              `json:"projects"`
	SecretVersions            int64              `json:"secret_versions"`
	KeyRecords                int64              `json:"key_records"`
	CertificateAuthorities    int64              `json:"certificate_authorities"`
	Certificates              int64              `json:"certificates"`
	MAC                       string             `json:"mac"`
}

type Backup struct {
	ID             string     `json:"id"`
	Status         string     `json:"status"`
	Manifest       Manifest   `json:"manifest"`
	EncryptedBytes int64      `json:"encrypted_bytes"`
	CreatedAt      time.Time  `json:"created_at"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
}

type Job struct {
	ID          string          `json:"id"`
	Type        string          `json:"type"`
	BackupID    string          `json:"backup_id,omitempty"`
	RequestedBy string          `json:"requested_by"`
	Status      string          `json:"status"`
	ErrorCode   string          `json:"error_code,omitempty"`
	Result      json.RawMessage `json:"result"`
	CreatedAt   time.Time       `json:"created_at"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
}

type Status struct {
	SampledAt             time.Time          `json:"sampled_at"`
	Enabled               bool               `json:"enabled"`
	RestoreEnabled        bool               `json:"restore_enabled"`
	ToolReady             bool               `json:"tool_ready"`
	ToolError             string             `json:"tool_error,omitempty"`
	BackupInterval        string             `json:"backup_interval"`
	BackupIntervalSeconds float64            `json:"backup_interval_seconds"`
	RetentionCount        int                `json:"retention_count"`
	Encryption            string             `json:"encryption"`
	EncryptionKeyID       string             `json:"encryption_key_id,omitempty"`
	RequiredRootKeys      []RootKeyReference `json:"required_root_keys"`
	LatestBackupAt        *time.Time         `json:"latest_backup_at,omitempty"`
	LatestVerifiedAt      *time.Time         `json:"latest_verified_at,omitempty"`
	PendingJobs           int64              `json:"pending_jobs"`
	LastRestoreExercise   *RestoreExercise   `json:"last_restore_exercise,omitempty"`
	RecoveryNotice        string             `json:"recovery_notice"`
}

type RestoreExercise struct {
	ID             string          `json:"id"`
	BackupID       string          `json:"backup_id"`
	TargetDatabase string          `json:"target_database"`
	Status         string          `json:"status"`
	Report         json.RawMessage `json:"report"`
	StartedAt      time.Time       `json:"started_at"`
	CompletedAt    *time.Time      `json:"completed_at,omitempty"`
}

type Service struct {
	pool           *pgxpool.Pool
	audit          *audit.PostgresStore
	cfg            config.Config
	root           keyprovider.Provider
	key            []byte
	keyID          string
	pgDump         string
	pgRestore      string
	auditPublicKey ed25519.PublicKey
	auditKeyID     string
	jobObserver    func(string, time.Duration, bool, error)
}

func NewService(pool *pgxpool.Pool, auditStore *audit.PostgresStore, cfg config.Config, root keyprovider.Provider) (*Service, error) {
	if pool == nil || auditStore == nil {
		return nil, errors.New("platform recovery requires PostgreSQL and durable audit")
	}
	s := &Service{pool: pool, audit: auditStore, cfg: cfg, root: root, pgDump: "pg_dump", pgRestore: "pg_restore"}
	if cfg.PlatformBackupDir == "" {
		return s, nil
	}
	if root == nil {
		return nil, errors.New("platform recovery requires the configured root key provider")
	}
	if err := secureBackupDirectory(cfg.PlatformBackupDir); err != nil {
		return nil, err
	}
	key, err := readEncryptionKey(cfg.PlatformBackupKeyFile)
	if err != nil {
		return nil, err
	}
	s.key = key
	digest := sha256.Sum256(key)
	s.keyID = hex.EncodeToString(digest[:])
	if path, err := exec.LookPath("pg_dump"); err == nil {
		s.pgDump = path
	} else {
		s.pgDump = ""
	}
	if path, err := exec.LookPath("pg_restore"); err == nil {
		s.pgRestore = path
	} else {
		s.pgRestore = ""
	}
	return s, nil
}

func (s *Service) Close() { clear(s.key) }

func (s *Service) SetJobObserver(observer func(string, time.Duration, bool, error)) {
	s.jobObserver = observer
}

func (s *Service) Enabled() bool { return len(s.key) == 32 && s.cfg.PlatformBackupDir != "" }

func (s *Service) Status(ctx context.Context) (Status, error) {
	status := Status{SampledAt: time.Now().UTC(), Enabled: s.Enabled(), RestoreEnabled: s.Enabled() && s.cfg.PlatformRestoreDatabase != "",
		ToolReady: s.pgDump != "" && s.pgRestore != "", BackupInterval: s.cfg.PlatformBackupInterval.Std().String(), BackupIntervalSeconds: s.cfg.PlatformBackupInterval.Std().Seconds(),
		RetentionCount: s.cfg.PlatformBackupRetention, Encryption: "AES-256-GCM chunked envelope with authenticated manifest",
		RecoveryNotice: "Database backups do not contain root or audit signing key bytes. Preserve every referenced key version in its independent recovery custody path."}
	if status.Enabled {
		status.EncryptionKeyID = s.keyID
	}
	if !status.ToolReady && status.Enabled {
		status.ToolError = "PostgreSQL client tools pg_dump and pg_restore are required in the API and worker images."
	}
	refs, err := s.requiredRootKeys(ctx)
	if err != nil {
		return Status{}, err
	}
	status.RequiredRootKeys = refs
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM platform_recovery_jobs WHERE status IN ('queued','running')`).Scan(&status.PendingJobs); err != nil {
		return Status{}, err
	}
	var latest, verified *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT max(created_at),max(verified_at) FROM platform_backups WHERE status='ready'`).Scan(&latest, &verified); err != nil {
		return Status{}, err
	}
	status.LatestBackupAt, status.LatestVerifiedAt = latest, verified
	var exercise RestoreExercise
	err = s.pool.QueryRow(ctx, `SELECT exercise_id,backup_id,target_database,status,report,started_at,completed_at
		FROM platform_restore_exercises ORDER BY started_at DESC LIMIT 1`).Scan(&exercise.ID, &exercise.BackupID, &exercise.TargetDatabase, &exercise.Status, &exercise.Report, &exercise.StartedAt, &exercise.CompletedAt)
	if err == nil {
		status.LastRestoreExercise = &exercise
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Status{}, err
	}
	return status, nil
}

func (s *Service) ListBackups(ctx context.Context, limit int) ([]Backup, error) {
	if limit < 1 || limit > 100 {
		limit = 30
	}
	rows, err := s.pool.Query(ctx, `SELECT backup_id,status,manifest,encrypted_bytes,created_at,verified_at
		FROM platform_backups ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Backup, 0)
	for rows.Next() {
		var item Backup
		var manifest []byte
		if err := rows.Scan(&item.ID, &item.Status, &manifest, &item.EncryptedBytes, &item.CreatedAt, &item.VerifiedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(manifest, &item.Manifest); err != nil {
			return nil, errors.New("backup catalog manifest is invalid")
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit < 1 || limit > 100 {
		limit = 30
	}
	rows, err := s.pool.Query(ctx, `SELECT job_id,job_type,COALESCE(backup_id,''),requested_by,status,COALESCE(error_code,''),result,created_at,started_at,completed_at
		FROM platform_recovery_jobs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Job, 0)
	for rows.Next() {
		var item Job
		if err := rows.Scan(&item.ID, &item.Type, &item.BackupID, &item.RequestedBy, &item.Status, &item.ErrorCode, &item.Result, &item.CreatedAt, &item.StartedAt, &item.CompletedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) loadBackup(ctx context.Context, id string) (Backup, error) {
	if !safeBackupID(id) {
		return Backup{}, errors.New("backup identifier is invalid")
	}
	var backup Backup
	var manifest []byte
	err := s.pool.QueryRow(ctx, `SELECT backup_id,status,manifest,encrypted_bytes,created_at,verified_at
		FROM platform_backups WHERE backup_id=$1`, id).Scan(&backup.ID, &backup.Status, &manifest, &backup.EncryptedBytes, &backup.CreatedAt, &backup.VerifiedAt)
	if err != nil {
		return Backup{}, errors.New("backup was not found")
	}
	if err := json.Unmarshal(manifest, &backup.Manifest); err != nil {
		return Backup{}, errors.New("backup manifest is invalid")
	}
	if backup.Status != "ready" {
		return Backup{}, errors.New("backup is not available for recovery")
	}
	return backup, nil
}

func (s *Service) Enqueue(ctx context.Context, kind, backupID, actor, requestID string) (Job, error) {
	if !s.Enabled() {
		return Job{}, errors.New("platform encrypted backups are not configured")
	}
	if (kind != "backup" && kind != "verify" && kind != "restore_test") || actor == "" || requestID == "" {
		return Job{}, errors.New("invalid platform recovery job")
	}
	if s.pgDump == "" || s.pgRestore == "" {
		return Job{}, errors.New("PostgreSQL client tools are unavailable")
	}
	if (kind == "verify" || kind == "restore_test") && backupID == "" {
		return Job{}, errors.New("backup identifier is required")
	}
	if kind == "restore_test" && s.cfg.PlatformRestoreDatabase == "" {
		return Job{}, errors.New("an isolated platform restore database is not configured")
	}
	if backupID != "" && !safeBackupID(backupID) {
		return Job{}, errors.New("backup identifier is invalid")
	}
	jobID, err := randomID()
	if err != nil {
		return Job{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Job{}, err
	}
	defer tx.Rollback(ctx)
	if kind == "backup" || kind == "restore_test" {
		lockID := backupScheduleLockID
		if kind == "restore_test" {
			lockID = restoreExerciseLockID
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID); err != nil {
			return Job{}, err
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_recovery_jobs WHERE job_type=$1 AND status IN ('queued','running'))`, kind).Scan(&active); err != nil {
			return Job{}, err
		}
		if active {
			if kind == "backup" {
				return Job{}, errors.New("a backup job is already queued or running")
			}
			return Job{}, errors.New("a restore exercise is already queued or running")
		}
	}
	if backupID != "" {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_backups WHERE backup_id=$1 AND status='ready')`, backupID).Scan(&exists); err != nil || !exists {
			return Job{}, errors.New("ready backup was not found")
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO platform_recovery_jobs(job_id,job_type,backup_id,requested_by,status)
		VALUES($1,$2,NULLIF($3,''),$4,'queued')`, jobID, kind, backupID, actor); err != nil {
		return Job{}, err
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: systemAuditOrganization, ActorType: "system_admin", ActorID: actor,
		Action: "platform.recovery." + strings.ReplaceAll(kind, "_", ".") + ".request", ResourceType: "platform-recovery-job", ResourceID: jobID, Outcome: "success", RequestID: requestID}); err != nil {
		return Job{}, errors.New("durable platform audit is unavailable")
	}
	if err := tx.Commit(ctx); err != nil {
		return Job{}, err
	}
	return Job{ID: jobID, Type: kind, BackupID: backupID, RequestedBy: actor, Status: "queued", CreatedAt: time.Now().UTC(), Result: json.RawMessage(`{}`)}, nil
}

func (s *Service) requiredRootKeys(ctx context.Context) ([]RootKeyReference, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT parent_key_id,parent_key_version FROM key_records
		WHERE key_type='organization_kek' AND status<>'revoked' ORDER BY parent_key_id,parent_key_version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RootKeyReference, 0)
	for rows.Next() {
		var ref RootKeyReference
		if err := rows.Scan(&ref.ID, &ref.Version); err != nil {
			return nil, err
		}
		items = append(items, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.root != nil {
		active := s.root.ActiveKey()
		found := false
		for _, ref := range items {
			if ref.ID == active.ID && ref.Version == active.Version {
				found = true
				break
			}
		}
		if !found {
			items = append(items, RootKeyReference{ID: active.ID, Version: active.Version})
		}
	}
	return items, nil
}

func (s *Service) backupManifest(ctx context.Context, id, databaseHash, databaseCipherHash, configHash string, databaseBytes, configBytes int64) (Manifest, error) {
	manifest := Manifest{FormatVersion: 1, BackupID: id, CreatedAt: time.Now().UTC(), DatabaseName: s.cfg.Database.Name,
		DatabaseSHA256: databaseHash, DatabaseCipherSHA256: databaseCipherHash, DatabaseBytes: databaseBytes, ConfigurationSHA256: configHash, ConfigurationBytes: configBytes,
		Encryption: "AES-256-GCM chunked envelope", EncryptionKeyID: s.keyID}
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(max(version),0) FROM schema_migrations`).Scan(&manifest.SchemaVersion); err != nil {
		return Manifest{}, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations),(SELECT count(*) FROM projects),
		(SELECT count(*) FROM secret_versions),(SELECT count(*) FROM key_records),
		(SELECT count(*) FROM horus_certificate_authorities),(SELECT count(*) FROM horus_certificates),
		(SELECT count(*) FROM audit_checkpoints)`).Scan(&manifest.Organizations, &manifest.Projects, &manifest.SecretVersions,
		&manifest.KeyRecords, &manifest.CertificateAuthorities, &manifest.Certificates, &manifest.AuditCheckpointCount); err != nil {
		return Manifest{}, err
	}
	rootKeys, err := s.requiredRootKeys(ctx)
	if err != nil {
		return Manifest{}, err
	}
	manifest.RequiredRootKeys = rootKeys
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT signer_key_id FROM audit_checkpoints ORDER BY signer_key_id`)
	if err != nil {
		return Manifest{}, err
	}
	defer rows.Close()
	manifest.AuditSignerKeyIDs = make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return Manifest{}, err
		}
		manifest.AuditSignerKeyIDs = append(manifest.AuditSignerKeyIDs, id)
	}
	if err := rows.Err(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

type safeConfig struct {
	Environment, HTTPAddr, PublicBaseURL, DashboardURL, RootKeyProvider, RootKeyDir, RootKMSKeyID string
	RootKMSAWSRegion                                                                              string
	RootKMSRetainedKeys                                                                           []config.RootKeyReference
	RootKMSKeyVersion                                                                             uint32
	WorkerHealthAddr                                                                              string
	MetricsAddr                                                                                   string
	WorkerMetricsAddr                                                                             string
	WorkerHealthURL                                                                               string
	LogLevel                                                                                      string
	LogFormat                                                                                     string
	DatabaseHost                                                                                  string
	DatabasePort                                                                                  int
	DatabaseName                                                                                  string
	DatabaseUser                                                                                  string
	DatabasePasswordFile                                                                          string
	DatabaseSSLMode                                                                               string
	RedisAddr                                                                                     string
	RedisPasswordFile                                                                             string
	RedisDB                                                                                       int
	RedisTLS                                                                                      bool
	AuditSigningKeyFile                                                                           string
	DynamicCredentialAllowedTargets                                                               []string
	AuditCheckpointInterval                                                                       string
	ReadHeaderTimeout                                                                             string
	ReadTimeout                                                                                   string
	WriteTimeout                                                                                  string
	IdleTimeout                                                                                   string
	ShutdownTimeout                                                                               string
	PlatformBackupInterval                                                                        string
	PlatformBackupRetention                                                                       int
	PlatformBackupDir                                                                             string
	PlatformBackupKeyFile                                                                         string
	PlatformRestoreDatabase                                                                       string
}

func (s *Service) safeConfiguration() ([]byte, error) {
	c := s.cfg
	return json.Marshal(safeConfig{Environment: c.Environment, HTTPAddr: c.HTTPAddr, PublicBaseURL: c.PublicBaseURL,
		DashboardURL: c.DashboardURL, RootKeyProvider: c.RootKeyProvider, RootKeyDir: c.RootKeyDir, RootKMSKeyID: c.RootKMSKeyID,
		RootKMSAWSRegion: c.RootKMSAWSRegion, RootKMSRetainedKeys: c.RootKMSRetainedKeys, RootKMSKeyVersion: c.RootKMSKeyVersion,
		WorkerHealthAddr: c.WorkerHealthAddr, MetricsAddr: c.MetricsAddr, WorkerMetricsAddr: c.WorkerMetricsAddr,
		WorkerHealthURL: c.WorkerHealthURL, LogLevel: c.LogLevel, LogFormat: c.LogFormat,
		DatabaseHost: c.Database.Host, DatabasePort: c.Database.Port, DatabaseName: c.Database.Name,
		DatabaseUser: c.Database.User, DatabasePasswordFile: c.Database.PasswordFile, DatabaseSSLMode: c.Database.SSLMode,
		RedisAddr: c.Redis.Addr, RedisPasswordFile: c.Redis.PasswordFile, RedisDB: c.Redis.DB, RedisTLS: c.Redis.TLS,
		AuditSigningKeyFile: c.AuditSigningKeyFile, DynamicCredentialAllowedTargets: c.DynamicCredentialAllowedTargets,
		AuditCheckpointInterval: c.AuditCheckpointInterval.Std().String(), ReadHeaderTimeout: c.ReadHeaderTimeout.Std().String(),
		ReadTimeout: c.ReadTimeout.Std().String(), WriteTimeout: c.WriteTimeout.Std().String(), IdleTimeout: c.IdleTimeout.Std().String(),
		ShutdownTimeout:        c.ShutdownTimeout.Std().String(),
		PlatformBackupInterval: c.PlatformBackupInterval.Std().String(), PlatformBackupRetention: c.PlatformBackupRetention,
		PlatformBackupDir: c.PlatformBackupDir, PlatformBackupKeyFile: c.PlatformBackupKeyFile,
		PlatformRestoreDatabase: c.PlatformRestoreDatabase})
}

func secureBackupDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("platform backup directory must be absolute")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return errors.New("platform backup directory cannot be created")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 ||
		info.Mode().Perm()&0o700 != 0o700 || !ownedByEffectiveUser(info) {
		return errors.New("platform backup directory must be owned by the service user with mode 0700 or stricter")
	}
	return nil
}

func readEncryptionKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) || info.Size() != 32 {
		return nil, errors.New("platform backup key must be a 32-byte regular file owned by the service user with mode 0600")
	}
	key, err := os.ReadFile(path)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("platform backup key cannot be read")
	}
	return key, nil
}

func ownedByEffectiveUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == syscall.Geteuid()
}

func safeBackupID(value string) bool {
	if len(value) != 32 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func randomID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errors.New("generate recovery identifier")
	}
	return hex.EncodeToString(random[:]), nil
}

func pgPassEscape(value string) string {
	return strings.NewReplacer("\\", "\\\\", ":", "\\:").Replace(value)
}

func (s *Service) pgEnvironment(databaseName, passFile string) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "PGHOST=" + s.cfg.Database.Host, "PGPORT=" + fmt.Sprint(s.cfg.Database.Port),
		"PGDATABASE=" + databaseName, "PGUSER=" + s.cfg.Database.User, "PGPASSFILE=" + passFile,
		"PGSSLMODE=" + s.cfg.Database.SSLMode, "PGCONNECT_TIMEOUT=10"}
}

func (s *Service) makePassFile(databaseName string) (string, error) {
	for _, value := range []string{s.cfg.Database.Host, databaseName, s.cfg.Database.User, s.cfg.Database.Secret()} {
		if strings.ContainsAny(value, "\r\n") {
			return "", errors.New("PostgreSQL credentials contain unsupported control characters")
		}
	}
	f, err := os.CreateTemp(s.cfg.PlatformBackupDir, ".pgpass-*")
	if err != nil {
		return "", errors.New("create temporary PostgreSQL credential file")
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", errors.New("protect temporary PostgreSQL credential file")
	}
	value := strings.Join([]string{pgPassEscape(s.cfg.Database.Host), fmt.Sprint(s.cfg.Database.Port),
		pgPassEscape(databaseName), pgPassEscape(s.cfg.Database.User), pgPassEscape(s.cfg.Database.Secret())}, ":") + "\n"
	if _, err := f.WriteString(value); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", errors.New("write temporary PostgreSQL credential file")
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", errors.New("close temporary PostgreSQL credential file")
	}
	return name, nil
}
