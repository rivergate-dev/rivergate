package keymanagement

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

const projectKeyRotationBatchSize = 100

type RotationJob struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      string     `json:"project_id"`
	FromKeyID      string     `json:"from_key_id"`
	FromKeyVersion uint32     `json:"from_key_version"`
	ToKeyID        string     `json:"to_key_id"`
	ToKeyVersion   uint32     `json:"to_key_version"`
	Status         string     `json:"status"`
	Processed      int64      `json:"processed"`
	Total          int64      `json:"total"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

// StartProjectKeyRotation activates a new project key and creates a durable
// job that rewraps historical DEKs in bounded transactions. Existing key
// versions remain available for rollback and database backup recovery.
func (s *Service) StartProjectKeyRotation(ctx context.Context, organizationID, projectID string, actor Actor) (job RotationJob, resultErr error) {
	if !keyIDPattern.MatchString(organizationID) || !keyIDPattern.MatchString(projectID) || !validActor(actor) {
		return RotationJob{}, errors.New("invalid project key rotation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return RotationJob{}, errors.New("begin project key rotation")
	}
	defer rollbackOnError(tx, &resultErr)
	if err := lockScope(ctx, tx, "organization-kek", organizationID, ""); err != nil {
		return RotationJob{}, err
	}
	if err := s.validateActiveRootKey(ctx, tx); err != nil {
		return RotationJob{}, err
	}
	if err := lockScope(ctx, tx, "project-key", organizationID, projectID); err != nil {
		return RotationJob{}, err
	}
	if existing, err := findRunningRotation(ctx, tx, organizationID, projectID); err == nil {
		if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
			Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
			Action: "key.project.rotate.request", ResourceType: "project-key-rotation", ResourceID: existing.ID,
			Outcome: "success", RequestID: actor.RequestID,
		}); err != nil {
			return RotationJob{}, errors.New("persist project key rotation request audit event")
		}
		if err := tx.Commit(ctx); err != nil {
			return RotationJob{}, errors.New("finish existing project key rotation lookup")
		}
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RotationJob{}, errors.New("read project key rotation state")
	}
	oldKey, err := activeProjectKey(ctx, tx, organizationID, projectID, true)
	if err != nil {
		return RotationJob{}, ErrKeyUnavailable
	}
	var maxVersion int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(key_version),0) FROM key_records
		WHERE organization_id=$1 AND project_id=$2 AND key_type='project_key'`, organizationID, projectID).Scan(&maxVersion); err != nil {
		return RotationJob{}, errors.New("read project key version history")
	}
	if maxVersion >= int64(^uint32(0)) {
		return RotationJob{}, errors.New("project key version space exhausted")
	}
	orgKeyRecord, err := activeOrganizationKey(ctx, tx, organizationID)
	if err != nil {
		return RotationJob{}, err
	}
	orgKey, err := s.unwrapOrganizationKey(ctx, orgKeyRecord)
	if err != nil {
		return RotationJob{}, err
	}
	defer clear(orgKey)
	material, err := randomKey()
	if err != nil {
		return RotationJob{}, err
	}
	defer clear(material)
	newKey, err := newReference(uint32(maxVersion + 1))
	if err != nil {
		return RotationJob{}, err
	}
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: orgKeyRecord.Reference.ID, ParentKeyVersion: orgKeyRecord.Reference.Version,
		ChildKeyID: newKey.ID, ChildKeyVersion: newKey.Version, Purpose: "project-encryption-key",
	}
	wrappedKey, err := cryptography.WrapKey(orgKey, material, wrapContext)
	if err != nil {
		return RotationJob{}, errors.New("wrap new project encryption key")
	}
	jobID, err := newReference(1)
	if err != nil {
		return RotationJob{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE key_records SET status='retained', updated_at=now()
		WHERE key_id=$1 AND key_version=$2 AND status='active'`, oldKey.Reference.ID, oldKey.Reference.Version); err != nil {
		return RotationJob{}, errors.New("retain previous project encryption key")
	}
	if err := insertRecord(ctx, tx, KeyRecord{
		Reference: newKey, OrganizationID: organizationID, ProjectID: projectID,
		Type: "project_key", Status: "active", ParentKeyID: orgKeyRecord.Reference.ID,
		ParentKeyVersion: orgKeyRecord.Reference.Version, WrappedKey: wrappedKey,
	}); err != nil {
		return RotationJob{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM secret_versions WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4) +
		(SELECT count(*) FROM anubis_kms_key_versions WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4 AND status<>'destroyed') +
		(SELECT count(*) FROM anubis_certificate_signing_keys WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4 AND status<>'destroyed')`,
		organizationID, projectID, oldKey.Reference.ID, oldKey.Reference.Version).Scan(&job.Total); err != nil {
		return RotationJob{}, errors.New("count project key rotation records")
	}
	if err := tx.QueryRow(ctx, `INSERT INTO project_key_rotation_jobs (
		job_id, organization_id, project_id, from_key_id, from_key_version, to_key_id, to_key_version,
		status, total_count, created_by, request_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8,$9,$10)
		RETURNING created_at, updated_at`, jobID.ID, organizationID, projectID,
		oldKey.Reference.ID, oldKey.Reference.Version, newKey.ID, newKey.Version,
		job.Total, actor.ID, actor.RequestID).Scan(&job.CreatedAt, &job.UpdatedAt); err != nil {
		return RotationJob{}, errors.New("create project key rotation job")
	}
	job.ID, job.OrganizationID, job.ProjectID = jobID.ID, organizationID, projectID
	job.FromKeyID, job.FromKeyVersion = oldKey.Reference.ID, oldKey.Reference.Version
	job.ToKeyID, job.ToKeyVersion, job.Status = newKey.ID, newKey.Version, "running"
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
		Action: "key.project.rotate.start", ResourceType: "project-key-rotation", ResourceID: job.ID,
		Outcome: "success", RequestID: actor.RequestID,
	}); err != nil {
		return RotationJob{}, errors.New("persist project key rotation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return RotationJob{}, errors.New("commit project key rotation start")
	}
	return job, nil
}

func (s *Service) GetProjectKeyRotation(ctx context.Context, organizationID, projectID, jobID string) (RotationJob, error) {
	if !keyIDPattern.MatchString(organizationID) || !keyIDPattern.MatchString(projectID) || !keyIDPattern.MatchString(jobID) {
		return RotationJob{}, errors.New("invalid project key rotation identifier")
	}
	var job RotationJob
	err := s.pool.QueryRow(ctx, `SELECT job_id, organization_id, project_id, from_key_id, from_key_version,
		to_key_id, to_key_version, status, processed_count, total_count, created_at, updated_at, completed_at
		FROM project_key_rotation_jobs WHERE organization_id=$1 AND project_id=$2 AND job_id=$3`,
		organizationID, projectID, jobID).Scan(&job.ID, &job.OrganizationID, &job.ProjectID,
		&job.FromKeyID, &job.FromKeyVersion, &job.ToKeyID, &job.ToKeyVersion, &job.Status,
		&job.Processed, &job.Total, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RotationJob{}, pgx.ErrNoRows
	}
	if err != nil {
		return RotationJob{}, errors.New("read project key rotation status")
	}
	return job, nil
}

// ProcessProjectKeyRotationBatch is called by the worker. PostgreSQL row locks
// provide exclusive job ownership; each batch and its audit event commit
// together, so a worker restart safely resumes from durable progress.
func (s *Service) ProcessProjectKeyRotationBatch(ctx context.Context) (worked bool, resultErr error) {
	return s.processProjectKeyRotationBatch(ctx, "", "", "")
}

// ProcessProjectKeyRotationBatchForJob is a scoped processor entry point for
// integration exercises. Production workers use the queue-wide method above.
func (s *Service) ProcessProjectKeyRotationBatchForJob(ctx context.Context, organizationID, projectID, jobID string) (bool, error) {
	if !keyIDPattern.MatchString(organizationID) || !keyIDPattern.MatchString(projectID) || !keyIDPattern.MatchString(jobID) {
		return false, errors.New("invalid project key rotation job scope")
	}
	return s.processProjectKeyRotationBatch(ctx, organizationID, projectID, jobID)
}

func (s *Service) processProjectKeyRotationBatch(ctx context.Context, organizationID, projectID, jobID string) (worked bool, resultErr error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("begin project key rotation batch")
	}
	defer rollbackOnError(tx, &resultErr)
	var job RotationJob
	var cursorEnvironment, cursorSecret, cursorKind, cursorKMSKeyID, cursorCertificateKeyID, requestID string
	var cursorVersion, cursorKMSVersion, cursorCertificateKeyVersion int
	query := `SELECT job_id, organization_id, project_id, from_key_id, from_key_version,
		to_key_id, to_key_version, cursor_kind, cursor_environment_id, cursor_secret_id, cursor_version_number,
		cursor_kms_key_id, cursor_kms_version,cursor_certificate_key_id,cursor_certificate_key_version,
		processed_count, total_count, request_id
		FROM project_key_rotation_jobs WHERE status='running'`
	args := []any{}
	if jobID != "" {
		query += ` AND organization_id=$1 AND project_id=$2 AND job_id=$3`
		args = append(args, organizationID, projectID, jobID)
	}
	query += ` ORDER BY created_at, job_id LIMIT 1 FOR UPDATE SKIP LOCKED`
	err = tx.QueryRow(ctx, query, args...).Scan(
		&job.ID, &job.OrganizationID, &job.ProjectID, &job.FromKeyID, &job.FromKeyVersion,
		&job.ToKeyID, &job.ToKeyVersion, &cursorKind, &cursorEnvironment, &cursorSecret, &cursorVersion,
		&cursorKMSKeyID, &cursorKMSVersion, &cursorCertificateKeyID, &cursorCertificateKeyVersion,
		&job.Processed, &job.Total, &requestID)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return false, errors.New("finish empty project key rotation poll")
		}
		return false, nil
	}
	if err != nil {
		return false, errors.New("claim project key rotation job")
	}
	oldKey, err := loadProjectKey(ctx, tx, s, job.OrganizationID, job.ProjectID, Reference{ID: job.FromKeyID, Version: job.FromKeyVersion})
	if err != nil {
		return true, err
	}
	defer clear(oldKey)
	newKey, err := loadProjectKey(ctx, tx, s, job.OrganizationID, job.ProjectID, Reference{ID: job.ToKeyID, Version: job.ToKeyVersion})
	if err != nil {
		return true, err
	}
	defer clear(newKey)
	type encryptedDEK struct {
		environmentID string
		secretID      string
		versionNumber int
		versionID     string
		envelope      cryptography.Envelope
	}
	items := make([]encryptedDEK, 0, projectKeyRotationBatchSize)
	if cursorKind == "secrets" {
		rows, err := tx.Query(ctx, `SELECT environment_id, secret_id, version_number, version_id, dek_id, dek_version,
			envelope_format, aad_version, algorithm, crypto_mode, crypto_suite_version, key_wrap_algorithm, key_wrap_version,
			kdf_algorithm, kdf_version, kem_algorithm, kem_version, kem_ciphertext, wrapped_kem_seed,
			COALESCE(kem_seed_key_type,''), COALESCE(kem_seed_key_id,''), COALESCE(kem_seed_key_version,0), wrapped_dek FROM secret_versions
		WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4
		AND (environment_id, secret_id, version_number) > ($5,$6,$7)
		ORDER BY environment_id, secret_id, version_number LIMIT $8 FOR UPDATE`,
			job.OrganizationID, job.ProjectID, job.FromKeyID, job.FromKeyVersion,
			cursorEnvironment, cursorSecret, cursorVersion, projectKeyRotationBatchSize)
		if err != nil {
			return true, errors.New("select project key rotation records")
		}
		for rows.Next() {
			var item encryptedDEK
			var format, aadVersion, dekVersion, suiteVersion, keyWrapVersion, kdfVersion, kemVersion int
			var seedKeyVersion int
			if err := rows.Scan(&item.environmentID, &item.secretID, &item.versionNumber, &item.versionID,
				&item.envelope.DEKID, &dekVersion, &format, &aadVersion, &item.envelope.Algorithm,
				&item.envelope.CryptoMode, &suiteVersion, &item.envelope.KeyWrapAlgorithm, &keyWrapVersion,
				&item.envelope.KDFAlgorithm, &kdfVersion, &item.envelope.KEMAlgorithm, &kemVersion,
				&item.envelope.KEMCiphertext, &item.envelope.WrappedKEMSeed, &item.envelope.KEMSeedKeyType,
				&item.envelope.KEMSeedKeyID, &seedKeyVersion, &item.envelope.WrappedDEK); err != nil {
				rows.Close()
				return true, errors.New("read project key rotation records")
			}
			item.envelope.FormatVersion = uint16(format)
			item.envelope.AADVersion = uint16(aadVersion)
			item.envelope.DEKVersion = uint32(dekVersion)
			item.envelope.CryptoSuiteVersion = uint16(suiteVersion)
			item.envelope.KeyWrapVersion = uint16(keyWrapVersion)
			item.envelope.KDFVersion = uint16(kdfVersion)
			item.envelope.KEMVersion = uint16(kemVersion)
			item.envelope.KEMSeedKeyVersion = uint32(seedKeyVersion)
			item.envelope.ProjectKeyID = job.FromKeyID
			item.envelope.ProjectKeyVersion = job.FromKeyVersion
			items = append(items, item)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return true, errors.New("read project key rotation records")
		}
		for _, item := range items {
			item.envelope.KEMCiphertext = append([]byte(nil), item.envelope.KEMCiphertext...)
			item.envelope.WrappedKEMSeed = append([]byte(nil), item.envelope.WrappedKEMSeed...)
			item.envelope.WrappedDEK = append([]byte(nil), item.envelope.WrappedDEK...)
			resource := cryptography.ResourceContext{OrganizationID: job.OrganizationID, ProjectID: job.ProjectID,
				EnvironmentID: item.environmentID, SecretID: item.secretID, VersionID: item.versionID,
				FormatVersion: item.envelope.FormatVersion}
			var wrapped, wrappedSeed []byte
			rewrap := func(seedKey []byte, seedRef Reference) error {
				var rewrapErr error
				wrapped, wrappedSeed, rewrapErr = cryptography.RewrapDEKWithSeedProtector(item.envelope, resource, oldKey,
					cryptography.KEMSeedProtector{Type: item.envelope.KEMSeedKeyType, ID: seedRef.ID,
						Version: seedRef.Version, Key: seedKey}, job.ToKeyID, job.ToKeyVersion, newKey)
				return rewrapErr
			}
			var err error
			if item.envelope.CryptoSuiteVersion >= 2 && item.envelope.CryptoMode != cryptography.CryptoModeClassical {
				seedRef := Reference{ID: item.envelope.KEMSeedKeyID, Version: item.envelope.KEMSeedKeyVersion}
				err = s.WithOrganizationKEKVersion(ctx, job.OrganizationID, seedRef, func(seedKey []byte, activeRef Reference) error {
					return rewrap(seedKey, activeRef)
				})
			} else {
				err = rewrap(oldKey, Reference{ID: job.FromKeyID, Version: job.FromKeyVersion})
			}
			if err != nil {
				return true, errors.New("rewrap project secret envelope keys")
			}
			newSeedType, newSeedID, newSeedVersion := item.envelope.KEMSeedKeyType, item.envelope.KEMSeedKeyID, item.envelope.KEMSeedKeyVersion
			if item.envelope.CryptoSuiteVersion == 1 && item.envelope.CryptoMode != cryptography.CryptoModeClassical {
				newSeedType, newSeedID, newSeedVersion = "project_key", job.ToKeyID, job.ToKeyVersion
			}
			command, err := tx.Exec(ctx, `UPDATE secret_versions SET project_key_id=$1, project_key_version=$2,
				wrapped_dek=$3, wrapped_kem_seed=$4, kem_seed_key_type=NULLIF($5,''),
				kem_seed_key_id=NULLIF($6,''), kem_seed_key_version=NULLIF($7,0)
			WHERE organization_id=$8 AND project_id=$9 AND environment_id=$10 AND secret_id=$11 AND version_number=$12
			AND project_key_id=$13 AND project_key_version=$14`,
				job.ToKeyID, job.ToKeyVersion, wrapped, wrappedSeed, newSeedType, newSeedID, newSeedVersion,
				job.OrganizationID, job.ProjectID, item.environmentID, item.secretID, item.versionNumber, job.FromKeyID, job.FromKeyVersion)
			clear(wrapped)
			clear(wrappedSeed)
			if err != nil || command.RowsAffected() != 1 {
				return true, errors.New("persist rewrapped project secret envelope keys")
			}
			cursorEnvironment, cursorSecret, cursorVersion = item.environmentID, item.secretID, item.versionNumber
		}
	}
	var remainingSecrets int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM secret_versions WHERE organization_id=$1
		AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4`,
		job.OrganizationID, job.ProjectID, job.FromKeyID, job.FromKeyVersion).Scan(&remainingSecrets); err != nil {
		return true, errors.New("verify project key rotation secret progress")
	}
	if cursorKind == "secrets" && remainingSecrets == 0 {
		cursorKind, cursorKMSKeyID, cursorKMSVersion = "kms", "", 0
	}
	if cursorKind == "secrets" && len(items) == 0 && remainingSecrets > 0 {
		// Restart a stale secret cursor after independent restore or metadata repair.
		cursorEnvironment, cursorSecret, cursorVersion = "", "", 0
	}
	kmsProcessedCount := 0
	if cursorKind == "kms" && len(items) < projectKeyRotationBatchSize {
		limit := projectKeyRotationBatchSize - len(items)
		rows, err := tx.Query(ctx, `SELECT key_id,version,wrapped_key FROM anubis_kms_key_versions
			WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4
			AND status<>'destroyed' AND (key_id,version)>($5,$6)
			ORDER BY key_id,version LIMIT $7 FOR UPDATE`, job.OrganizationID, job.ProjectID,
			job.FromKeyID, job.FromKeyVersion, cursorKMSKeyID, cursorKMSVersion, limit)
		if err != nil {
			return true, errors.New("select project KMS key rotation records")
		}
		type wrappedKMSKey struct {
			keyID   string
			version uint32
			wrapped []byte
		}
		kmsItems := make([]wrappedKMSKey, 0, limit)
		for rows.Next() {
			var item wrappedKMSKey
			if err := rows.Scan(&item.keyID, &item.version, &item.wrapped); err != nil {
				rows.Close()
				return true, errors.New("read project KMS key rotation records")
			}
			item.wrapped = append([]byte(nil), item.wrapped...)
			kmsItems = append(kmsItems, item)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return true, errors.New("read project KMS key rotation records")
		}
		for _, item := range kmsItems {
			oldContext := cryptography.KeyWrapContext{OrganizationID: job.OrganizationID, ProjectID: job.ProjectID,
				ParentKeyID: job.FromKeyID, ParentKeyVersion: job.FromKeyVersion,
				ChildKeyID: item.keyID, ChildKeyVersion: item.version, Purpose: "anubis-kms-key"}
			material, err := cryptography.UnwrapKey(oldKey, item.wrapped, oldContext)
			clear(item.wrapped)
			if err != nil || len(material) != cryptography.AES256KeySize {
				clear(material)
				return true, ErrKeyUnavailable
			}
			newContext := oldContext
			newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
			wrapped, err := cryptography.WrapKey(newKey, material, newContext)
			clear(material)
			if err != nil {
				return true, errors.New("rewrap customer-managed KMS key")
			}
			command, err := tx.Exec(ctx, `UPDATE anubis_kms_key_versions SET project_key_id=$1,project_key_version=$2,wrapped_key=$3
				WHERE key_id=$4 AND version=$5 AND project_key_id=$6 AND project_key_version=$7`,
				job.ToKeyID, job.ToKeyVersion, wrapped, item.keyID, item.version, job.FromKeyID, job.FromKeyVersion)
			clear(wrapped)
			if err != nil || command.RowsAffected() != 1 {
				return true, errors.New("persist rewrapped customer-managed KMS key")
			}
			cursorKMSKeyID, cursorKMSVersion = item.keyID, int(item.version)
		}
		kmsProcessedCount = len(kmsItems)
	}
	var remainingKMS, remaining int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM anubis_kms_key_versions WHERE organization_id=$1
		AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4 AND status<>'destroyed'`,
		job.OrganizationID, job.ProjectID, job.FromKeyID, job.FromKeyVersion).Scan(&remainingKMS); err != nil {
		return true, errors.New("verify project KMS key rotation progress")
	}
	if cursorKind == "kms" && remainingKMS == 0 {
		cursorKind, cursorCertificateKeyID, cursorCertificateKeyVersion = "certificate_keys", "", 0
	}
	certificateProcessedCount := 0
	if cursorKind == "certificate_keys" && len(items)+kmsProcessedCount < projectKeyRotationBatchSize {
		limit := projectKeyRotationBatchSize - len(items) - kmsProcessedCount
		rows, err := tx.Query(ctx, `SELECT key_id,key_version,wrapped_dek FROM anubis_certificate_signing_keys
			WHERE organization_id=$1 AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4
			AND status<>'destroyed' AND (key_id,key_version)>($5,$6)
			ORDER BY key_id,key_version LIMIT $7 FOR UPDATE`, job.OrganizationID, job.ProjectID,
			job.FromKeyID, job.FromKeyVersion, cursorCertificateKeyID, cursorCertificateKeyVersion, limit)
		if err != nil {
			return true, errors.New("select certificate signing key rotation records")
		}
		type wrappedCertificateDEK struct {
			keyID   string
			version uint32
			wrapped []byte
		}
		certificateItems := make([]wrappedCertificateDEK, 0, limit)
		for rows.Next() {
			var item wrappedCertificateDEK
			if err := rows.Scan(&item.keyID, &item.version, &item.wrapped); err != nil {
				rows.Close()
				return true, errors.New("read certificate signing key rotation records")
			}
			item.wrapped = append([]byte(nil), item.wrapped...)
			certificateItems = append(certificateItems, item)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return true, errors.New("read certificate signing key rotation records")
		}
		for _, item := range certificateItems {
			oldContext := cryptography.KeyWrapContext{OrganizationID: job.OrganizationID, ProjectID: job.ProjectID,
				ParentKeyID: job.FromKeyID, ParentKeyVersion: job.FromKeyVersion,
				ChildKeyID: item.keyID, ChildKeyVersion: item.version, Purpose: "horus-ca-key-dek"}
			dek, err := cryptography.UnwrapKey(oldKey, item.wrapped, oldContext)
			clear(item.wrapped)
			if err != nil || len(dek) != cryptography.AES256KeySize {
				clear(dek)
				return true, ErrKeyUnavailable
			}
			newContext := oldContext
			newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
			wrapped, err := cryptography.WrapKey(newKey, dek, newContext)
			clear(dek)
			if err != nil {
				return true, errors.New("rewrap certificate signing key DEK")
			}
			command, err := tx.Exec(ctx, `UPDATE anubis_certificate_signing_keys
				SET project_key_id=$1,project_key_version=$2,wrapped_dek=$3
				WHERE key_id=$4 AND key_version=$5 AND project_key_id=$6 AND project_key_version=$7`,
				job.ToKeyID, job.ToKeyVersion, wrapped, item.keyID, item.version, job.FromKeyID, job.FromKeyVersion)
			clear(wrapped)
			if err != nil || command.RowsAffected() != 1 {
				return true, errors.New("persist rewrapped certificate signing key DEK")
			}
			cursorCertificateKeyID, cursorCertificateKeyVersion = item.keyID, int(item.version)
		}
		certificateProcessedCount = len(certificateItems)
	}
	var remainingCertificates int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM anubis_certificate_signing_keys WHERE organization_id=$1
		AND project_id=$2 AND project_key_id=$3 AND project_key_version=$4 AND status<>'destroyed'`,
		job.OrganizationID, job.ProjectID, job.FromKeyID, job.FromKeyVersion).Scan(&remainingCertificates); err != nil {
		return true, errors.New("verify certificate signing key rotation progress")
	}
	remaining = remainingSecrets + remainingKMS + remainingCertificates
	if remaining > job.Total {
		return true, errors.New("project key rotation remaining count exceeds its starting total")
	}
	completed := remaining == 0
	if cursorKind == "kms" && kmsProcessedCount == 0 && remainingKMS > 0 {
		cursorKMSKeyID, cursorKMSVersion = "", 0
	}
	if cursorKind == "certificate_keys" && certificateProcessedCount == 0 && remainingCertificates > 0 {
		cursorCertificateKeyID, cursorCertificateKeyVersion = "", 0
	}
	processed := job.Total - remaining
	job.Status = "running"
	if completed {
		job.Status = "completed"
	}
	var completedAt any
	if completed {
		completedAt = time.Now().UTC()
	}
	if _, err := tx.Exec(ctx, `UPDATE project_key_rotation_jobs SET status=$1,cursor_kind=$2,cursor_environment_id=$3,
		cursor_secret_id=$4,cursor_version_number=$5,cursor_kms_key_id=$6,cursor_kms_version=$7,
		cursor_certificate_key_id=$8,cursor_certificate_key_version=$9,processed_count=$10,updated_at=now(),completed_at=$11 WHERE job_id=$12`,
		job.Status, cursorKind, cursorEnvironment, cursorSecret, cursorVersion, cursorKMSKeyID, cursorKMSVersion,
		cursorCertificateKeyID, cursorCertificateKeyVersion, processed, completedAt, job.ID); err != nil {
		return true, errors.New("persist project key rotation progress")
	}
	action := "key.project.rotate.progress"
	if completed {
		action = "key.project.rotate.complete"
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: job.OrganizationID, ActorType: "key-rotation-worker", ActorID: "rivergate-worker",
		Action: action, ResourceType: "project-key-rotation", ResourceID: job.ID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return true, errors.New("persist project key rotation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return true, errors.New("commit project key rotation batch")
	}
	return true, nil
}

// RunProjectKeyRotations polls durable PostgreSQL state and processes bounded
// batches. Redis is not used as the source of truth or as a job payload store.
func (s *Service) RunProjectKeyRotations(ctx context.Context, interval time.Duration, onError func(error), onResult ...func(time.Duration, bool, error)) error {
	if interval <= 0 {
		return errors.New("project key rotation interval must be positive")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for batch := 0; batch < 10; batch++ {
			started := time.Now()
			worked, err := s.ProcessProjectKeyRotationBatch(ctx)
			if len(onResult) > 0 && onResult[0] != nil {
				onResult[0](time.Since(started), worked, err)
			}
			if err != nil {
				if onError != nil {
					onError(err)
				}
				break
			}
			if !worked {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func findRunningRotation(ctx context.Context, tx pgx.Tx, organizationID, projectID string) (RotationJob, error) {
	var job RotationJob
	err := tx.QueryRow(ctx, `SELECT job_id, organization_id, project_id, from_key_id, from_key_version,
		to_key_id, to_key_version, status, processed_count, total_count, created_at, updated_at, completed_at
		FROM project_key_rotation_jobs WHERE organization_id=$1 AND project_id=$2 AND status='running'`,
		organizationID, projectID).Scan(&job.ID, &job.OrganizationID, &job.ProjectID,
		&job.FromKeyID, &job.FromKeyVersion, &job.ToKeyID, &job.ToKeyVersion, &job.Status,
		&job.Processed, &job.Total, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt)
	return job, err
}

func activeProjectKey(ctx context.Context, tx pgx.Tx, organizationID, projectID string, lock bool) (KeyRecord, error) {
	var record KeyRecord
	query := `SELECT key_id, key_version, organization_id, project_id, key_type, status,
		parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE organization_id=$1 AND project_id=$2 AND key_type='project_key' AND status='active'`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query, organizationID, projectID).Scan(&record.Reference.ID, &record.Reference.Version,
		&record.OrganizationID, &record.ProjectID, &record.Type, &record.Status,
		&record.ParentKeyID, &record.ParentKeyVersion, &record.WrappedKey)
	return record, err
}

func loadProjectKey(ctx context.Context, tx pgx.Tx, s *Service, organizationID, projectID string, ref Reference) ([]byte, error) {
	var projectRecord KeyRecord
	err := tx.QueryRow(ctx, `SELECT key_id, key_version, organization_id, project_id, key_type, status,
		parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE organization_id=$1 AND project_id=$2 AND key_id=$3 AND key_version=$4
		AND key_type='project_key' AND status <> 'revoked'`, organizationID, projectID, ref.ID, ref.Version).
		Scan(&projectRecord.Reference.ID, &projectRecord.Reference.Version, &projectRecord.OrganizationID,
			&projectRecord.ProjectID, &projectRecord.Type, &projectRecord.Status,
			&projectRecord.ParentKeyID, &projectRecord.ParentKeyVersion, &projectRecord.WrappedKey)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	var orgRecord KeyRecord
	err = tx.QueryRow(ctx, `SELECT key_id, key_version, organization_id, COALESCE(project_id,''), key_type,
		status, parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE organization_id=$1 AND key_id=$2 AND key_type='organization_kek' AND status <> 'revoked'`,
		organizationID, projectRecord.ParentKeyID).Scan(&orgRecord.Reference.ID, &orgRecord.Reference.Version,
		&orgRecord.OrganizationID, &orgRecord.ProjectID, &orgRecord.Type, &orgRecord.Status,
		&orgRecord.ParentKeyID, &orgRecord.ParentKeyVersion, &orgRecord.WrappedKey)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	orgKey, err := s.unwrapOrganizationKey(ctx, orgRecord)
	if err != nil {
		return nil, err
	}
	defer clear(orgKey)
	context := cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: orgRecord.Reference.ID, ParentKeyVersion: orgRecord.Reference.Version,
		ChildKeyID: projectRecord.Reference.ID, ChildKeyVersion: projectRecord.Reference.Version,
		Purpose: "project-encryption-key",
	}
	key, err := cryptography.UnwrapKey(orgKey, projectRecord.WrappedKey, context)
	if err != nil || len(key) != cryptography.AES256KeySize {
		clear(key)
		return nil, ErrKeyUnavailable
	}
	return key, nil
}
