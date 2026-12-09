package keymanagement

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

const hierarchyRotationBatchSize = 50

type HierarchyRotationJob struct {
	ID             string     `json:"id"`
	Scope          string     `json:"scope"`
	OrganizationID string     `json:"organization_id,omitempty"`
	FromKeyID      string     `json:"from_key_id,omitempty"`
	FromKeyVersion uint32     `json:"from_key_version,omitempty"`
	ToKeyID        string     `json:"to_key_id"`
	ToKeyVersion   uint32     `json:"to_key_version"`
	Status         string     `json:"status"`
	Processed      int64      `json:"processed"`
	Total          int64      `json:"total"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	RequestID      string     `json:"-"`
}

// EnsureRootKeyState pins this deployment to one configured root version. A
// mismatch stops startup until an operator starts the audited root rewrap job.
func (s *Service) EnsureRootKeyState(ctx context.Context) error {
	rootRef := s.root.ActiveKey()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin configured root key validation")
	}
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(ctx, `INSERT INTO root_key_state (singleton,key_id,key_version)
		VALUES (TRUE,$1,$2) ON CONFLICT (singleton) DO NOTHING`, rootRef.ID, rootRef.Version)
	if err != nil {
		return errors.New("initialize configured root key state")
	}
	var configuredID string
	var configuredVersion uint32
	if err := tx.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE FOR SHARE`).Scan(&configuredID, &configuredVersion); err != nil {
		return errors.New("read configured root key state")
	}
	if configuredID != rootRef.ID || configuredVersion != rootRef.Version {
		return errors.New("configured root key version differs from database state; complete the operator root rotation procedure")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("finish configured root key validation")
	}
	s.rootStateRequired = true
	return nil
}

// StartOrganizationKEKRotation activates a fresh KEK and schedules rewrapping
// its retained project keys and provider configuration keys.
func (s *Service) StartOrganizationKEKRotation(ctx context.Context, organizationID string, actor Actor) (job HierarchyRotationJob, resultErr error) {
	if !keyIDPattern.MatchString(organizationID) || !validActor(actor) {
		return HierarchyRotationJob{}, errors.New("invalid organization key rotation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return HierarchyRotationJob{}, errors.New("begin organization key rotation")
	}
	defer rollbackOnError(tx, &resultErr)
	if err := lockScope(ctx, tx, "organization-kek", organizationID, ""); err != nil {
		return HierarchyRotationJob{}, err
	}
	if err := s.validateActiveRootKey(ctx, tx); err != nil {
		return HierarchyRotationJob{}, err
	}
	if existing, err := findHierarchyRotation(ctx, tx, "organization", organizationID); err == nil {
		if err := s.appendHierarchyAudit(ctx, tx, organizationID, actor, "key.organization.rotate.request", existing.ID, "success"); err != nil {
			return HierarchyRotationJob{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return HierarchyRotationJob{}, errors.New("finish organization key rotation lookup")
		}
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return HierarchyRotationJob{}, errors.New("read organization key rotation state")
	}
	oldKey, err := activeOrganizationKey(ctx, tx, organizationID)
	if err != nil {
		return HierarchyRotationJob{}, ErrKeyUnavailable
	}
	var maxVersion int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(key_version),0) FROM key_records
		WHERE organization_id=$1 AND project_id IS NULL AND key_type='organization_kek'`, organizationID).Scan(&maxVersion); err != nil {
		return HierarchyRotationJob{}, errors.New("read organization key version history")
	}
	if maxVersion >= int64(^uint32(0)) {
		return HierarchyRotationJob{}, errors.New("organization key version space exhausted")
	}
	rootRef := s.root.ActiveKey()
	material, err := randomKey()
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	defer clear(material)
	newKey, err := newReference(uint32(maxVersion + 1))
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	wrapContext := cryptography.KeyWrapContext{OrganizationID: organizationID,
		ParentKeyID: rootRef.ID, ParentKeyVersion: rootRef.Version,
		ChildKeyID: newKey.ID, ChildKeyVersion: newKey.Version, Purpose: "organization-kek"}
	wrapped, err := s.root.Wrap(ctx, rootRef, material, wrapContext)
	if err != nil {
		return HierarchyRotationJob{}, errors.New("wrap new organization key")
	}
	if _, err := tx.Exec(ctx, `UPDATE key_records SET status='retained',updated_at=now()
		WHERE organization_id=$1 AND key_id=$2 AND key_version=$3 AND status='active'`,
		organizationID, oldKey.Reference.ID, oldKey.Reference.Version); err != nil {
		return HierarchyRotationJob{}, errors.New("retain previous organization key")
	}
	if err := insertRecord(ctx, tx, KeyRecord{Reference: newKey, OrganizationID: organizationID,
		Type: "organization_kek", Status: "active", ParentKeyID: rootRef.ID,
		ParentKeyVersion: rootRef.Version, WrappedKey: wrapped}); err != nil {
		return HierarchyRotationJob{}, err
	}
	var total int64
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM key_records WHERE organization_id=$1 AND key_type='project_key' AND status<>'revoked' AND parent_key_id=$2 AND parent_key_version=$3) +
		(SELECT count(*) FROM dynamic_credential_providers WHERE organization_id=$1 AND organization_key_id=$2 AND organization_key_version=$3) +
		(SELECT count(*) FROM secret_versions WHERE organization_id=$1 AND kem_seed_key_type='organization_kek' AND kem_seed_key_id=$2 AND kem_seed_key_version=$3)`,
		organizationID, oldKey.Reference.ID, oldKey.Reference.Version).Scan(&total); err != nil {
		return HierarchyRotationJob{}, errors.New("count organization key references")
	}
	jobID, err := newReference(1)
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	job, err = insertHierarchyRotation(ctx, tx, HierarchyRotationJob{
		ID: jobID.ID, Scope: "organization", OrganizationID: organizationID,
		FromKeyID: oldKey.Reference.ID, FromKeyVersion: oldKey.Reference.Version,
		ToKeyID: newKey.ID, ToKeyVersion: newKey.Version, Status: "running", Total: total,
	}, actor)
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	if err := s.appendHierarchyAudit(ctx, tx, organizationID, actor, "key.organization.rotate.start", job.ID, "success"); err != nil {
		return HierarchyRotationJob{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return HierarchyRotationJob{}, errors.New("commit organization key rotation")
	}
	return job, nil
}

// StartRootKeyRotation starts rewrapping persistent root-key references under
// the provider's active root version. The operator must activate and back up
// the new root version, then restart API and worker before calling this.
func (s *Service) StartRootKeyRotation(ctx context.Context, actor Actor) (job HierarchyRotationJob, resultErr error) {
	if !validActor(actor) {
		return HierarchyRotationJob{}, errors.New("invalid root key rotation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return HierarchyRotationJob{}, errors.New("begin root key rotation")
	}
	defer rollbackOnError(tx, &resultErr)
	if err := lockScope(ctx, tx, "root-key", "rivergate-system", ""); err != nil {
		return HierarchyRotationJob{}, err
	}
	if existing, err := findHierarchyRotation(ctx, tx, "root", ""); err == nil {
		if existing.ToKeyID != s.root.ActiveKey().ID || existing.ToKeyVersion != s.root.ActiveKey().Version {
			return HierarchyRotationJob{}, errors.New("a root key rotation is already running for a different root version")
		}
		if err := s.appendHierarchyAudit(ctx, tx, "rivergate-system", actor, "key.root.rotate.request", existing.ID, "success"); err != nil {
			return HierarchyRotationJob{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return HierarchyRotationJob{}, errors.New("finish root key rotation lookup")
		}
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return HierarchyRotationJob{}, errors.New("read root key rotation state")
	}
	rootRef := s.root.ActiveKey()
	var currentRootID string
	var currentRootVersion uint32
	rootStateErr := tx.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE FOR UPDATE`).Scan(&currentRootID, &currentRootVersion)
	if rootStateErr == nil && currentRootID == rootRef.ID && currentRootVersion == rootRef.Version {
		return HierarchyRotationJob{}, errors.New("active root key version has not changed")
	}
	if rootStateErr != nil && !errors.Is(rootStateErr, pgx.ErrNoRows) {
		return HierarchyRotationJob{}, errors.New("read previous root key state")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO root_key_state(singleton,key_id,key_version) VALUES(TRUE,$1,$2)
		ON CONFLICT(singleton) DO UPDATE SET key_id=EXCLUDED.key_id,key_version=EXCLUDED.key_version,updated_at=now()`,
		rootRef.ID, rootRef.Version); err != nil {
		return HierarchyRotationJob{}, errors.New("activate new root key state")
	}
	var total int64
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM key_records WHERE key_type='organization_kek' AND status<>'revoked' AND
			(parent_key_id<>$1 OR parent_key_version<>$2)) +
		(SELECT count(*) FROM oidc_provider_configs WHERE root_key_id<>$1 OR root_key_version<>$2)`,
		rootRef.ID, rootRef.Version).Scan(&total); err != nil {
		return HierarchyRotationJob{}, errors.New("count root key references")
	}
	jobID, err := newReference(1)
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	job, err = insertHierarchyRotation(ctx, tx, HierarchyRotationJob{
		ID: jobID.ID, Scope: "root", ToKeyID: rootRef.ID, ToKeyVersion: rootRef.Version,
		Status: "running", Total: total,
	}, actor)
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	if err := s.appendHierarchyAudit(ctx, tx, "rivergate-system", actor, "key.root.rotate.start", job.ID, "success"); err != nil {
		return HierarchyRotationJob{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return HierarchyRotationJob{}, errors.New("commit root key rotation")
	}
	return job, nil
}

func (s *Service) GetHierarchyRotation(ctx context.Context, scope, organizationID, jobID string) (HierarchyRotationJob, error) {
	if (scope != "root" && scope != "organization") || !keyIDPattern.MatchString(jobID) ||
		(scope == "organization" && !keyIDPattern.MatchString(organizationID)) {
		return HierarchyRotationJob{}, errors.New("invalid key rotation job scope")
	}
	var job HierarchyRotationJob
	err := s.pool.QueryRow(ctx, `SELECT job_id,scope,COALESCE(organization_id,''),COALESCE(from_key_id,''),
		COALESCE(from_key_version,0),to_key_id,to_key_version,status,processed_count,total_count,created_at,updated_at,completed_at
		FROM key_hierarchy_rotation_jobs WHERE scope=$1 AND organization_id IS NOT DISTINCT FROM $2 AND job_id=$3`,
		scope, nullableProject(organizationID), jobID).Scan(&job.ID, &job.Scope, &job.OrganizationID,
		&job.FromKeyID, &job.FromKeyVersion, &job.ToKeyID, &job.ToKeyVersion, &job.Status,
		&job.Processed, &job.Total, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt)
	if err != nil {
		return HierarchyRotationJob{}, err
	}
	return job, nil
}

func (s *Service) ProcessKeyHierarchyRotationBatch(ctx context.Context) (worked bool, resultErr error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("begin key hierarchy rotation batch")
	}
	defer rollbackOnError(tx, &resultErr)
	var job HierarchyRotationJob
	err = tx.QueryRow(ctx, `SELECT job_id,scope,COALESCE(organization_id,''),COALESCE(from_key_id,''),
		COALESCE(from_key_version,0),to_key_id,to_key_version,status,processed_count,total_count,request_id
		FROM key_hierarchy_rotation_jobs WHERE status='running' ORDER BY created_at,job_id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(
		&job.ID, &job.Scope, &job.OrganizationID, &job.FromKeyID, &job.FromKeyVersion,
		&job.ToKeyID, &job.ToKeyVersion, &job.Status, &job.Processed, &job.Total, &job.RequestID)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return false, errors.New("finish empty key hierarchy rotation poll")
		}
		return false, nil
	}
	if err != nil {
		return false, errors.New("claim key hierarchy rotation job")
	}
	processed := int64(0)
	if job.Scope == "root" {
		processed, err = s.rewrapRootReferences(ctx, tx, job)
	} else {
		processed, err = s.rewrapOrganizationReferences(ctx, tx, job)
	}
	if err != nil {
		return true, err
	}
	job.Processed += processed
	var remaining bool
	if job.Scope == "root" {
		err = tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM key_records WHERE key_type='organization_kek' AND status<>'revoked' AND
				(parent_key_id<>$1 OR parent_key_version<>$2)) OR EXISTS(
			SELECT 1 FROM oidc_provider_configs WHERE root_key_id<>$1 OR root_key_version<>$2)`,
			job.ToKeyID, job.ToKeyVersion).Scan(&remaining)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM key_records WHERE organization_id=$1 AND key_type='project_key' AND status<>'revoked'
				AND parent_key_id=$2 AND parent_key_version=$3) OR EXISTS(
			SELECT 1 FROM dynamic_credential_providers WHERE organization_id=$1
				AND organization_key_id=$2 AND organization_key_version=$3) OR EXISTS(
			SELECT 1 FROM secret_versions WHERE organization_id=$1 AND kem_seed_key_type='organization_kek'
				AND kem_seed_key_id=$2 AND kem_seed_key_version=$3)`,
			job.OrganizationID, job.FromKeyID, job.FromKeyVersion).Scan(&remaining)
	}
	if err != nil {
		return true, errors.New("check key hierarchy rotation remainder")
	}
	if remaining {
		job.Status = "running"
	} else {
		job.Status = "completed"
	}
	if _, err := tx.Exec(ctx, `UPDATE key_hierarchy_rotation_jobs SET status=$2,processed_count=$3,
		updated_at=now(),completed_at=CASE WHEN $2='completed' THEN now() ELSE NULL END WHERE job_id=$1`,
		job.ID, job.Status, job.Processed); err != nil {
		return true, errors.New("persist key hierarchy rotation progress")
	}
	actorType, actorID, action, orgID := "system", "rivergate-key-rotation-worker", "key.organization.rotate.progress", job.OrganizationID
	if job.Scope == "root" {
		actorType, actorID, action, orgID = "system", "rivergate-key-rotation-worker", "key.root.rotate.progress", "rivergate-system"
	}
	if job.Status == "completed" {
		action = "key." + job.Scope + ".rotate.complete"
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: orgID, ActorType: actorType,
		ActorID: actorID, Action: action, ResourceType: "key-hierarchy-rotation", ResourceID: job.ID,
		Outcome: "success", RequestID: job.RequestID}); err != nil {
		return true, errors.New("persist key hierarchy rotation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return true, errors.New("commit key hierarchy rotation batch")
	}
	return true, nil
}

func (s *Service) rewrapRootReferences(ctx context.Context, tx pgx.Tx, job HierarchyRotationJob) (int64, error) {
	var records []KeyRecord
	rows, err := tx.Query(ctx, `SELECT key_id,key_version,organization_id,COALESCE(project_id,''),key_type,status,
		parent_key_id,parent_key_version,wrapped_key FROM key_records WHERE key_type='organization_kek'
		AND status<>'revoked' AND (parent_key_id<>$1 OR parent_key_version<>$2)
		ORDER BY organization_id,key_id LIMIT $3`, job.ToKeyID, job.ToKeyVersion, hierarchyRotationBatchSize)
	if err != nil {
		return 0, errors.New("read root-wrapped organization keys")
	}
	for rows.Next() {
		var record KeyRecord
		if err := rows.Scan(&record.Reference.ID, &record.Reference.Version, &record.OrganizationID,
			&record.ProjectID, &record.Type, &record.Status, &record.ParentKeyID,
			&record.ParentKeyVersion, &record.WrappedKey); err != nil {
			rows.Close()
			return 0, errors.New("read root-wrapped organization key")
		}
		records = append(records, record)
	}
	rows.Close()
	if rows.Err() != nil {
		return 0, errors.New("read root-wrapped organization keys")
	}
	for _, record := range records {
		oldRef := keyprovider.Reference{ID: record.ParentKeyID, Version: record.ParentKeyVersion}
		wrapContext := cryptography.KeyWrapContext{OrganizationID: record.OrganizationID,
			ParentKeyID: oldRef.ID, ParentKeyVersion: oldRef.Version,
			ChildKeyID: record.Reference.ID, ChildKeyVersion: record.Reference.Version, Purpose: "organization-kek"}
		material, err := s.root.Unwrap(ctx, oldRef, record.WrappedKey, wrapContext)
		if err != nil {
			return 0, errors.New("unwrap organization key during root rotation")
		}
		newContext := wrapContext
		newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
		wrapped, wrapErr := s.root.Wrap(ctx, keyprovider.Reference{ID: job.ToKeyID, Version: job.ToKeyVersion}, material, newContext)
		clear(material)
		if wrapErr != nil {
			return 0, errors.New("rewrap organization key during root rotation")
		}
		if _, err := tx.Exec(ctx, `UPDATE key_records SET parent_key_id=$3,parent_key_version=$4,wrapped_key=$5,updated_at=now()
			WHERE key_id=$1 AND key_version=$2 AND parent_key_id=$6 AND parent_key_version=$7`,
			record.Reference.ID, record.Reference.Version, job.ToKeyID, job.ToKeyVersion,
			wrapped, oldRef.ID, oldRef.Version); err != nil {
			return 0, errors.New("persist root-rotated organization key")
		}
	}
	processed := int64(len(records))
	var oidc struct {
		configVersion uint32
		rootID        string
		rootVersion   uint32
		wrapped       []byte
	}
	err = tx.QueryRow(ctx, `SELECT config_version,root_key_id,root_key_version,wrapped_data_key
		FROM oidc_provider_configs WHERE root_key_id<>$1 OR root_key_version<>$2 LIMIT 1 FOR UPDATE`,
		job.ToKeyID, job.ToKeyVersion).Scan(&oidc.configVersion, &oidc.rootID, &oidc.rootVersion,
		&oidc.wrapped)
	if err == nil {
		oldRef := keyprovider.Reference{ID: oidc.rootID, Version: oidc.rootVersion}
		childID := fmt.Sprintf("oidc-client-secret-v%d", oidc.configVersion)
		wrapContext := cryptography.KeyWrapContext{OrganizationID: "rivergate-system", ParentKeyID: oldRef.ID,
			ParentKeyVersion: oldRef.Version, ChildKeyID: childID, ChildKeyVersion: oidc.configVersion,
			Purpose: "oidc-client-secret"}
		material, err := s.root.Unwrap(ctx, oldRef, oidc.wrapped, wrapContext)
		if err != nil {
			return processed, errors.New("unwrap OIDC data key during root rotation")
		}
		newContext := wrapContext
		newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
		wrapped, wrapErr := s.root.Wrap(ctx, keyprovider.Reference{ID: job.ToKeyID, Version: job.ToKeyVersion}, material, newContext)
		clear(material)
		if wrapErr != nil {
			return processed, errors.New("rewrap OIDC data key during root rotation")
		}
		if _, err := tx.Exec(ctx, `UPDATE oidc_provider_configs SET root_key_id=$1,root_key_version=$2,wrapped_data_key=$3
			WHERE singleton=TRUE AND config_version=$4`, job.ToKeyID, job.ToKeyVersion, wrapped, oidc.configVersion); err != nil {
			return processed, errors.New("persist root-rotated OIDC data key")
		}
		processed++
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return processed, errors.New("read root-wrapped OIDC data key")
	}
	return processed, nil
}

func (s *Service) rewrapOrganizationReferences(ctx context.Context, tx pgx.Tx, job HierarchyRotationJob) (int64, error) {
	oldRef := Reference{ID: job.FromKeyID, Version: job.FromKeyVersion}
	var oldKey, newKey []byte
	if err := s.WithOrganizationKEKVersion(ctx, job.OrganizationID, oldRef, func(key []byte, _ Reference) error {
		oldKey = append([]byte(nil), key...)
		return nil
	}); err != nil {
		return 0, errors.New("load previous organization key for rotation")
	}
	defer clear(oldKey)
	if err := s.WithOrganizationKEK(ctx, job.OrganizationID, func(key []byte, ref Reference) error {
		if ref.ID != job.ToKeyID || ref.Version != job.ToKeyVersion {
			return errors.New("active organization key changed during rotation")
		}
		newKey = append([]byte(nil), key...)
		return nil
	}); err != nil {
		return 0, errors.New("load active organization key for rotation")
	}
	defer clear(newKey)
	processed := int64(0)
	type wrappedSeedRecord struct {
		projectID, environmentID, secretID, dekID string
		versionNumber                             int
		wrapped                                   []byte
	}
	var seeds []wrappedSeedRecord
	seedRows, err := tx.Query(ctx, `SELECT project_id,environment_id,secret_id,version_number,dek_id,wrapped_kem_seed
		FROM secret_versions WHERE organization_id=$1 AND kem_seed_key_type='organization_kek'
		AND kem_seed_key_id=$2 AND kem_seed_key_version=$3
		ORDER BY project_id,environment_id,secret_id,version_number LIMIT $4 FOR UPDATE`,
		job.OrganizationID, oldRef.ID, oldRef.Version, hierarchyRotationBatchSize)
	if err != nil {
		return 0, errors.New("read ML-KEM seeds during organization rotation")
	}
	for seedRows.Next() {
		var item wrappedSeedRecord
		if err := seedRows.Scan(&item.projectID, &item.environmentID, &item.secretID, &item.versionNumber,
			&item.dekID, &item.wrapped); err != nil {
			seedRows.Close()
			return 0, errors.New("read ML-KEM seed during organization rotation")
		}
		seeds = append(seeds, item)
	}
	seedRows.Close()
	if seedRows.Err() != nil {
		return 0, errors.New("read ML-KEM seeds during organization rotation")
	}
	for _, item := range seeds {
		wrapContext := cryptography.KeyWrapContext{OrganizationID: job.OrganizationID, ProjectID: item.projectID,
			ParentKeyID: oldRef.ID, ParentKeyVersion: oldRef.Version,
			ChildKeyID: "mlkem768-" + item.dekID, ChildKeyVersion: 1, Purpose: "secret-version-mlkem768-seed-v1"}
		seed, err := cryptography.UnwrapKey(oldKey, item.wrapped, wrapContext)
		if err != nil {
			return processed, errors.New("unwrap ML-KEM seed during organization rotation")
		}
		newCtx := wrapContext
		newCtx.ParentKeyID, newCtx.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
		wrapped, wrapErr := cryptography.WrapKey(newKey, seed, newCtx)
		clear(seed)
		if wrapErr != nil {
			return processed, errors.New("rewrap ML-KEM seed during organization rotation")
		}
		command, updateErr := tx.Exec(ctx, `UPDATE secret_versions SET wrapped_kem_seed=$1,kem_seed_key_id=$2,kem_seed_key_version=$3
			WHERE organization_id=$4 AND project_id=$5 AND environment_id=$6 AND secret_id=$7 AND version_number=$8
			AND kem_seed_key_type='organization_kek' AND kem_seed_key_id=$9 AND kem_seed_key_version=$10`,
			wrapped, job.ToKeyID, job.ToKeyVersion, job.OrganizationID, item.projectID, item.environmentID,
			item.secretID, item.versionNumber, oldRef.ID, oldRef.Version)
		if updateErr != nil || command.RowsAffected() != 1 {
			return processed, errors.New("persist organization-rotated ML-KEM seed")
		}
		processed++
	}
	var keys []KeyRecord
	rows, err := tx.Query(ctx, `SELECT key_id,key_version,organization_id,COALESCE(project_id,''),key_type,status,
		parent_key_id,parent_key_version,wrapped_key FROM key_records WHERE organization_id=$1 AND key_type='project_key'
		AND status<>'revoked' AND parent_key_id=$2 AND parent_key_version=$3
		ORDER BY project_id,key_id LIMIT $4`, job.OrganizationID, oldRef.ID, oldRef.Version, hierarchyRotationBatchSize)
	if err != nil {
		return 0, errors.New("read project keys during organization rotation")
	}
	for rows.Next() {
		var record KeyRecord
		if err := rows.Scan(&record.Reference.ID, &record.Reference.Version, &record.OrganizationID,
			&record.ProjectID, &record.Type, &record.Status, &record.ParentKeyID,
			&record.ParentKeyVersion, &record.WrappedKey); err != nil {
			rows.Close()
			return 0, errors.New("read project key during organization rotation")
		}
		keys = append(keys, record)
	}
	rows.Close()
	if rows.Err() != nil {
		return 0, errors.New("read project keys during organization rotation")
	}
	for _, record := range keys {
		wrapContext := cryptography.KeyWrapContext{OrganizationID: job.OrganizationID, ProjectID: record.ProjectID,
			ParentKeyID: oldRef.ID, ParentKeyVersion: oldRef.Version,
			ChildKeyID: record.Reference.ID, ChildKeyVersion: record.Reference.Version, Purpose: "project-encryption-key"}
		material, err := cryptography.UnwrapKey(oldKey, record.WrappedKey, wrapContext)
		if err != nil {
			return processed, errors.New("unwrap project key during organization rotation")
		}
		newContext := wrapContext
		newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
		wrapped, wrapErr := cryptography.WrapKey(newKey, material, newContext)
		clear(material)
		if wrapErr != nil {
			return processed, errors.New("rewrap project key during organization rotation")
		}
		if _, err := tx.Exec(ctx, `UPDATE key_records SET parent_key_id=$4,parent_key_version=$5,wrapped_key=$6,updated_at=now()
			WHERE organization_id=$1 AND key_id=$2 AND key_version=$3 AND parent_key_id=$7 AND parent_key_version=$8`,
			job.OrganizationID, record.Reference.ID, record.Reference.Version, job.ToKeyID, job.ToKeyVersion,
			wrapped, oldRef.ID, oldRef.Version); err != nil {
			return processed, errors.New("persist organization-rotated project key")
		}
		processed++
	}
	var providers []struct {
		id, projectID string
		version       uint32
		wrapped       []byte
	}
	rows, err = tx.Query(ctx, `SELECT provider_id,project_id,config_version,wrapped_data_key FROM dynamic_credential_providers
		WHERE organization_id=$1 AND organization_key_id=$2 AND organization_key_version=$3
		ORDER BY project_id,provider_id LIMIT $4`, job.OrganizationID, oldRef.ID, oldRef.Version, hierarchyRotationBatchSize)
	if err != nil {
		return processed, errors.New("read provider keys during organization rotation")
	}
	for rows.Next() {
		var item struct {
			id, projectID string
			version       uint32
			wrapped       []byte
		}
		if err := rows.Scan(&item.id, &item.projectID, &item.version, &item.wrapped); err != nil {
			rows.Close()
			return processed, errors.New("read provider key during organization rotation")
		}
		providers = append(providers, item)
	}
	rows.Close()
	if rows.Err() != nil {
		return processed, errors.New("read provider keys during organization rotation")
	}
	for _, item := range providers {
		wrapContext := cryptography.KeyWrapContext{OrganizationID: job.OrganizationID, ProjectID: item.projectID,
			ParentKeyID: oldRef.ID, ParentKeyVersion: oldRef.Version,
			ChildKeyID: item.id, ChildKeyVersion: item.version, Purpose: "dynamic-credential-provider-config"}
		material, err := cryptography.UnwrapKey(oldKey, item.wrapped, wrapContext)
		if err != nil {
			return processed, errors.New("unwrap provider configuration key during organization rotation")
		}
		newContext := wrapContext
		newContext.ParentKeyID, newContext.ParentKeyVersion = job.ToKeyID, job.ToKeyVersion
		wrapped, wrapErr := cryptography.WrapKey(newKey, material, newContext)
		clear(material)
		if wrapErr != nil {
			return processed, errors.New("rewrap provider configuration key during organization rotation")
		}
		if _, err := tx.Exec(ctx, `UPDATE dynamic_credential_providers SET organization_key_id=$3,
			organization_key_version=$4,wrapped_data_key=$5,updated_at=now()
			WHERE organization_id=$1 AND provider_id=$2 AND organization_key_id=$6 AND organization_key_version=$7`,
			job.OrganizationID, item.id, job.ToKeyID, job.ToKeyVersion, wrapped, oldRef.ID, oldRef.Version); err != nil {
			return processed, errors.New("persist organization-rotated provider key")
		}
		processed++
	}
	return processed, nil
}

func (s *Service) RunKeyHierarchyRotations(ctx context.Context, interval time.Duration, onError func(error), onResult ...func(time.Duration, bool, error)) error {
	if interval <= 0 {
		return errors.New("key hierarchy rotation interval must be positive")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for batch := 0; batch < 10; batch++ {
			started := time.Now()
			worked, err := s.ProcessKeyHierarchyRotationBatch(ctx)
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

func findHierarchyRotation(ctx context.Context, tx pgx.Tx, scope, organizationID string) (HierarchyRotationJob, error) {
	var job HierarchyRotationJob
	err := tx.QueryRow(ctx, `SELECT job_id,scope,COALESCE(organization_id,''),COALESCE(from_key_id,''),
		COALESCE(from_key_version,0),to_key_id,to_key_version,status,processed_count,total_count,created_at,updated_at,completed_at
		FROM key_hierarchy_rotation_jobs WHERE scope=$1 AND organization_id IS NOT DISTINCT FROM $2 AND status='running' FOR UPDATE`,
		scope, nullableProject(organizationID)).Scan(&job.ID, &job.Scope, &job.OrganizationID,
		&job.FromKeyID, &job.FromKeyVersion, &job.ToKeyID, &job.ToKeyVersion, &job.Status,
		&job.Processed, &job.Total, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt)
	return job, err
}

func insertHierarchyRotation(ctx context.Context, tx pgx.Tx, job HierarchyRotationJob, actor Actor) (HierarchyRotationJob, error) {
	var organization any
	if job.Scope == "organization" {
		organization = job.OrganizationID
	}
	var fromID any
	var fromVersion any
	if job.FromKeyID != "" {
		fromID, fromVersion = job.FromKeyID, job.FromKeyVersion
	}
	err := tx.QueryRow(ctx, `INSERT INTO key_hierarchy_rotation_jobs
		(job_id,scope,organization_id,from_key_id,from_key_version,to_key_id,to_key_version,status,total_count,created_by,request_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8,$9,$10) RETURNING created_at,updated_at`,
		job.ID, job.Scope, organization, fromID, fromVersion, job.ToKeyID, job.ToKeyVersion,
		job.Total, actor.ID, actor.RequestID).Scan(&job.CreatedAt, &job.UpdatedAt)
	if err != nil {
		return HierarchyRotationJob{}, errors.New("create key hierarchy rotation job")
	}
	job.Status = "running"
	return job, nil
}

func (s *Service) appendHierarchyAudit(ctx context.Context, tx pgx.Tx, organizationID string, actor Actor, action, jobID, outcome string) error {
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: actor.Type, ActorID: actor.ID, Action: action,
		ResourceType: "key-hierarchy-rotation", ResourceID: jobID,
		Outcome: outcome, RequestID: actor.RequestID}); err != nil {
		return errors.New("persist key hierarchy rotation audit event")
	}
	return nil
}
