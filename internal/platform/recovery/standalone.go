package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	postgres "github.com/rivergate-dev/rivergate/internal/platform/database"
)

// RestoreStandalone restores a catalog-independent backup into the configured,
// isolated empty database. It is intended for recovery when the source catalog
// is unavailable.
func RestoreStandalone(ctx context.Context, cfg config.Config, backupID, pgRestorePath string) (map[string]any, error) {
	if !safeBackupID(backupID) || !filepath.IsAbs(cfg.PlatformBackupDir) || !filepath.IsAbs(cfg.PlatformBackupKeyFile) ||
		!strings.HasPrefix(cfg.PlatformRestoreDatabase, "rivergate_restore_") || cfg.PlatformRestoreDatabase == cfg.Database.Name {
		return nil, errors.New("platform standalone restore configuration is invalid")
	}
	if pgRestorePath == "" {
		var err error
		pgRestorePath, err = exec.LookPath("pg_restore")
		if err != nil {
			return nil, errors.New("pg_restore is unavailable")
		}
	}
	if err := secureBackupDirectory(cfg.PlatformBackupDir); err != nil {
		return nil, err
	}
	key, err := readEncryptionKey(cfg.PlatformBackupKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	manifestPath := filepath.Join(cfg.PlatformBackupDir, backupID+".manifest.json")
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Mode()&os.ModeSymlink != 0 || manifestInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("authenticated recovery manifest is unavailable or unsafe")
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, errors.New("read authenticated recovery manifest")
	}
	var manifest Manifest
	if json.Unmarshal(manifestBytes, &manifest) != nil || manifest.FormatVersion != 1 || manifest.BackupID != backupID || manifest.DatabaseName != cfg.Database.Name {
		return nil, errors.New("recovery manifest does not match this backup and source database")
	}
	canonical, err := manifestPayload(manifest)
	if err != nil || !verifyManifestMAC(key, canonical, manifest.MAC) {
		return nil, errors.New("recovery manifest authentication failed")
	}
	digest := sha256.Sum256(key)
	if manifest.EncryptionKeyID != hex.EncodeToString(digest[:]) {
		return nil, errors.New("configured backup key does not match the recovery manifest")
	}
	databasePath := filepath.Join(cfg.PlatformBackupDir, backupID+".database.enc")
	configPath := filepath.Join(cfg.PlatformBackupDir, backupID+".config.enc")
	if err := verifyFileHash(databasePath, manifest.DatabaseCipherSHA256); err != nil {
		return nil, errors.New("encrypted database backup digest verification failed")
	}
	if err := verifyFileHash(configPath, manifest.ConfigurationCipherSHA256); err != nil {
		return nil, errors.New("encrypted configuration backup digest verification failed")
	}
	databasePlain, err := decryptToTemp(ctx, cfg.PlatformBackupDir, databasePath, key, "database:"+backupID)
	if err != nil {
		return nil, err
	}
	defer os.Remove(databasePlain)
	if err := verifyFileHash(databasePlain, manifest.DatabaseSHA256); err != nil {
		return nil, errors.New("database backup authentication failed")
	}
	configPlain, err := decryptToTemp(ctx, cfg.PlatformBackupDir, configPath, key, "configuration:"+backupID)
	if err != nil {
		return nil, err
	}
	defer os.Remove(configPlain)
	if err := verifyFileHash(configPath, manifest.ConfigurationCipherSHA256); err != nil {
		return nil, errors.New("encrypted configuration backup digest verification failed")
	}
	if err := verifyFileHash(configPlain, manifest.ConfigurationSHA256); err != nil {
		return nil, errors.New("configuration backup authentication failed")
	}
	list := exec.CommandContext(ctx, pgRestorePath, "--list", databasePlain)
	list.Stdout, list.Stderr = nil, nil
	if err := list.Run(); err != nil {
		return nil, errors.New("PostgreSQL archive integrity check failed")
	}

	targetConfig := cfg.Database
	targetConfig.Name = cfg.PlatformRestoreDatabase
	targetPool, err := postgres.NewPool(ctx, targetConfig)
	if err != nil {
		return nil, errors.New("connect to isolated restore database")
	}
	defer targetPool.Close()
	if err := ensureEmptyRestoreDatabase(ctx, targetPool); err != nil {
		return nil, err
	}

	service := &Service{cfg: cfg}
	passFile, err := service.makePassFile(cfg.PlatformRestoreDatabase)
	if err != nil {
		return nil, err
	}
	defer os.Remove(passFile)
	command := exec.CommandContext(ctx, pgRestorePath, "--exit-on-error", "--no-owner", "--no-privileges", "--dbname", cfg.PlatformRestoreDatabase, databasePlain)
	command.Env = service.pgEnvironment(cfg.PlatformRestoreDatabase, passFile)
	command.Stdout, command.Stderr = nil, nil
	if err := command.Run(); err != nil {
		return nil, errors.New("PostgreSQL restore command failed; the isolated target may contain a partial restore")
	}
	var schemaVersion int64
	if err := targetPool.QueryRow(ctx, `SELECT COALESCE(max(version),0) FROM schema_migrations`).Scan(&schemaVersion); err != nil || schemaVersion < manifest.SchemaVersion {
		return nil, errors.New("restored schema version does not meet the backup manifest")
	}
	var organizations, projects, secrets, keys, authorities, certificates int64
	if err := targetPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations),(SELECT count(*) FROM projects),
		(SELECT count(*) FROM secret_versions),(SELECT count(*) FROM key_records),
		(SELECT count(*) FROM horus_certificate_authorities),(SELECT count(*) FROM horus_certificates)`).Scan(
		&organizations, &projects, &secrets, &keys, &authorities, &certificates); err != nil {
		return nil, errors.New("read restored recovery inventory")
	}
	return map[string]any{"status": "restored", "backup_id": backupID, "target_database": cfg.PlatformRestoreDatabase,
		"schema_version": schemaVersion, "organizations": organizations, "projects": projects,
		"secret_versions": secrets, "key_records": keys, "certificate_authorities": authorities, "certificates": certificates,
		"required_root_keys": manifest.RequiredRootKeys, "audit_signer_key_ids": manifest.AuditSignerKeyIDs}, nil
}

func ensureEmptyRestoreDatabase(ctx context.Context, pool *pgxpool.Pool) error {
	var hasObjects bool
	if err := pool.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public') AND nspname NOT LIKE 'pg_%') OR
		EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public') OR
		EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') OR
		EXISTS(SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public')`).Scan(&hasObjects); err != nil || hasObjects {
		return errors.New("restore database must be empty and created from template0")
	}
	return nil
}
