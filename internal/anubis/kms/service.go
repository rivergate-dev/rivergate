// Package keymanagement persists only wrapped organization and project keys.
package keymanagement

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

var (
	ErrKeyUnavailable = errors.New("required key material is unavailable")
	keyIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,254}$`)
)

type Actor struct {
	Type      string
	ID        string
	RequestID string
}

type Reference struct {
	ID      string
	Version uint32
}

type KeyRecord struct {
	Reference        Reference
	OrganizationID   string
	ProjectID        string
	Type             string
	Status           string
	ParentKeyID      string
	ParentKeyVersion uint32
	WrappedKey       []byte
}

type Service struct {
	pool              *pgxpool.Pool
	root              keyprovider.Provider
	audit             *audit.PostgresStore
	rootStateRequired bool
}

func NewService(pool *pgxpool.Pool, root keyprovider.Provider, auditStore *audit.PostgresStore) (*Service, error) {
	if pool == nil || root == nil || auditStore == nil {
		return nil, errors.New("PostgreSQL, root key provider, and audit store are required")
	}
	return &Service{pool: pool, root: root, audit: auditStore}, nil
}

func (s *Service) CreateOrganizationKEK(ctx context.Context, organizationID string, actor Actor) (result Reference, resultErr error) {
	if !keyIDPattern.MatchString(organizationID) || !validActor(actor) {
		return Reference{}, errors.New("invalid organization key request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Reference{}, fmt.Errorf("begin organization key creation: %w", err)
	}
	defer rollbackOnError(tx, &resultErr)
	if err := lockScope(ctx, tx, "organization-kek", organizationID, ""); err != nil {
		return Reference{}, err
	}
	if err := s.validateActiveRootKey(ctx, tx); err != nil {
		return Reference{}, err
	}
	version, err := nextVersion(ctx, tx, organizationID, "", "organization_kek")
	if err != nil {
		return Reference{}, err
	}
	material, err := randomKey()
	if err != nil {
		return Reference{}, err
	}
	defer clear(material)
	keyRef, err := newReference(version)
	if err != nil {
		return Reference{}, err
	}
	rootRef := s.root.ActiveKey()
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID:   organizationID,
		ParentKeyID:      rootRef.ID,
		ParentKeyVersion: rootRef.Version,
		ChildKeyID:       keyRef.ID,
		ChildKeyVersion:  keyRef.Version,
		Purpose:          "organization-kek",
	}
	wrapped, err := s.root.Wrap(ctx, rootRef, material, wrapContext)
	if err != nil {
		return Reference{}, fmt.Errorf("wrap organization key: %w", err)
	}
	if err := insertRecord(ctx, tx, KeyRecord{
		Reference: keyRef, OrganizationID: organizationID, Type: "organization_kek", Status: "active",
		ParentKeyID: rootRef.ID, ParentKeyVersion: rootRef.Version, WrappedKey: wrapped,
	}); err != nil {
		return Reference{}, err
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
		Action: "key.organization.create", ResourceType: "organization-key", ResourceID: keyRef.ID,
		Outcome: "success", RequestID: actor.RequestID,
	}); err != nil {
		return Reference{}, fmt.Errorf("audit organization key creation: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Reference{}, fmt.Errorf("commit organization key creation: %w", err)
	}
	return keyRef, nil
}

func (s *Service) validateActiveRootKey(ctx context.Context, tx pgx.Tx) error {
	if !s.rootStateRequired {
		return nil
	}
	active := s.root.ActiveKey()
	var configuredID string
	var configuredVersion uint32
	if err := tx.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE FOR SHARE`).Scan(&configuredID, &configuredVersion); err != nil ||
		configuredID != active.ID || configuredVersion != active.Version {
		return errors.New("active root key differs from the recorded deployment root")
	}
	return nil
}

// validateReadRootKey rejects requests from a process whose configured root
// version no longer matches the deployment state. It runs in the same
// metadata snapshot used to select the wrapped key.
func (s *Service) validateReadRootKey(ctx context.Context, tx pgx.Tx) error {
	if !s.rootStateRequired {
		return nil
	}
	active := s.root.ActiveKey()
	var configuredID string
	var configuredVersion uint32
	if err := tx.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE`).Scan(&configuredID, &configuredVersion); err != nil ||
		configuredID != active.ID || configuredVersion != active.Version {
		return errors.New("active root key differs from the recorded deployment root")
	}
	return nil
}

// WithOrganizationKEK exposes active organization key material only for the
// duration of the callback and clears it when the callback returns.
func (s *Service) WithOrganizationKEK(ctx context.Context, organizationID string, use func([]byte, Reference) error) error {
	return s.withOrganizationKEK(ctx, organizationID, nil, use)
}

// WithOrganizationKEKVersion permits use of retained, non-revoked versions
// while decrypting data wrapped before an organization KEK rotation.
func (s *Service) WithOrganizationKEKVersion(ctx context.Context, organizationID string, reference Reference,
	use func([]byte, Reference) error) error {
	if reference.ID == "" || reference.Version == 0 {
		return errors.New("invalid organization key reference")
	}
	return s.withOrganizationKEK(ctx, organizationID, &reference, use)
}

func (s *Service) withOrganizationKEK(ctx context.Context, organizationID string, requested *Reference,
	use func([]byte, Reference) error) error {
	if !keyIDPattern.MatchString(organizationID) || use == nil {
		return errors.New("invalid organization key access request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return errors.New("begin organization key read")
	}
	if err := s.validateReadRootKey(ctx, tx); err != nil {
		_ = tx.Rollback(ctx)
		return ErrKeyUnavailable
	}
	var record KeyRecord
	if requested == nil {
		record, err = activeOrganizationKey(ctx, tx, organizationID)
	} else {
		err = tx.QueryRow(ctx, `SELECT key_id,key_version,organization_id,COALESCE(project_id,''),key_type,status,
			parent_key_id,parent_key_version,wrapped_key FROM key_records
			WHERE organization_id=$1 AND project_id IS NULL AND key_type='organization_kek'
			AND key_id=$2 AND key_version=$3 AND status<>'revoked'`, organizationID, requested.ID, requested.Version).
			Scan(&record.Reference.ID, &record.Reference.Version, &record.OrganizationID, &record.ProjectID,
				&record.Type, &record.Status, &record.ParentKeyID, &record.ParentKeyVersion, &record.WrappedKey)
		if err != nil {
			err = ErrKeyUnavailable
		}
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		return ErrKeyUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("finish organization key metadata read")
	}
	material, err := s.unwrapOrganizationKey(ctx, record)
	if err != nil {
		return err
	}
	defer clear(material)
	return use(material, record.Reference)
}

func (s *Service) CreateProjectKey(ctx context.Context, organizationID, projectID string, actor Actor) (result Reference, resultErr error) {
	if !keyIDPattern.MatchString(organizationID) || !keyIDPattern.MatchString(projectID) || !validActor(actor) {
		return Reference{}, errors.New("invalid project key request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Reference{}, fmt.Errorf("begin project key creation: %w", err)
	}
	defer rollbackOnError(tx, &resultErr)
	if err := lockScope(ctx, tx, "organization-kek", organizationID, ""); err != nil {
		return Reference{}, err
	}
	if err := s.validateActiveRootKey(ctx, tx); err != nil {
		return Reference{}, err
	}
	if err := lockScope(ctx, tx, "project-key", organizationID, projectID); err != nil {
		return Reference{}, err
	}
	version, err := nextVersion(ctx, tx, organizationID, projectID, "project_key")
	if err != nil {
		return Reference{}, err
	}
	orgRecord, err := activeOrganizationKey(ctx, tx, organizationID)
	if err != nil {
		return Reference{}, err
	}
	orgKey, err := s.unwrapOrganizationKey(ctx, orgRecord)
	if err != nil {
		return Reference{}, err
	}
	defer clear(orgKey)
	projectKey, err := randomKey()
	if err != nil {
		return Reference{}, err
	}
	defer clear(projectKey)
	keyRef, err := newReference(version)
	if err != nil {
		return Reference{}, err
	}
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: orgRecord.Reference.ID, ParentKeyVersion: orgRecord.Reference.Version,
		ChildKeyID: keyRef.ID, ChildKeyVersion: keyRef.Version, Purpose: "project-encryption-key",
	}
	wrapped, err := cryptography.WrapKey(orgKey, projectKey, wrapContext)
	if err != nil {
		return Reference{}, fmt.Errorf("wrap project key: %w", err)
	}
	if err := insertRecord(ctx, tx, KeyRecord{
		Reference: keyRef, OrganizationID: organizationID, ProjectID: projectID,
		Type: "project_key", Status: "active", ParentKeyID: orgRecord.Reference.ID,
		ParentKeyVersion: orgRecord.Reference.Version, WrappedKey: wrapped,
	}); err != nil {
		return Reference{}, err
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
		Action: "key.project.create", ResourceType: "project-key", ResourceID: keyRef.ID,
		Outcome: "success", RequestID: actor.RequestID,
	}); err != nil {
		return Reference{}, fmt.Errorf("audit project key creation: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Reference{}, fmt.Errorf("commit project key creation: %w", err)
	}
	return keyRef, nil
}

// WithProjectKey scopes project key material to a callback and clears it afterward.
func (s *Service) WithProjectKey(ctx context.Context, organizationID, projectID string, use func([]byte, Reference) error) (resultErr error) {
	return s.withProjectKey(ctx, organizationID, projectID, nil, use)
}

// WithProjectKeyVersion permits decrypting historical envelopes under retained keys.
func (s *Service) WithProjectKeyVersion(ctx context.Context, organizationID, projectID string, reference Reference, use func([]byte, Reference) error) error {
	if reference.ID == "" || reference.Version == 0 {
		return errors.New("invalid project key reference")
	}
	return s.withProjectKey(ctx, organizationID, projectID, &reference, use)
}

func (s *Service) withProjectKey(ctx context.Context, organizationID, projectID string, requested *Reference, use func([]byte, Reference) error) (resultErr error) {
	if !keyIDPattern.MatchString(organizationID) || !keyIDPattern.MatchString(projectID) || use == nil {
		return errors.New("invalid project key access request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("begin project key read: %w", err)
	}
	txDone := false
	defer func() {
		if !txDone {
			rollbackOnError(tx, &resultErr)
		}
	}()
	if err := s.validateReadRootKey(ctx, tx); err != nil {
		return ErrKeyUnavailable
	}
	var projectRecord KeyRecord
	query := `SELECT key_id, key_version, organization_id, COALESCE(project_id, ''), key_type,
		status, parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE organization_id = $1 AND project_id = $2 AND key_type = 'project_key' AND status = 'active'`
	args := []any{organizationID, projectID}
	if requested != nil {
		query = `SELECT key_id, key_version, organization_id, COALESCE(project_id, ''), key_type,
			status, parent_key_id, parent_key_version, wrapped_key FROM key_records
			WHERE organization_id = $1 AND project_id = $2 AND key_type = 'project_key'
			AND key_id = $3 AND key_version = $4 AND status <> 'revoked'`
		args = append(args, requested.ID, requested.Version)
	}
	if err := tx.QueryRow(ctx, query, args...).Scan(&projectRecord.Reference.ID, &projectRecord.Reference.Version,
		&projectRecord.OrganizationID, &projectRecord.ProjectID, &projectRecord.Type, &projectRecord.Status,
		&projectRecord.ParentKeyID, &projectRecord.ParentKeyVersion, &projectRecord.WrappedKey); err != nil {
		return ErrKeyUnavailable
	}
	var orgRecord KeyRecord
	if err := tx.QueryRow(ctx, `SELECT key_id, key_version, organization_id, COALESCE(project_id, ''), key_type,
		status, parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE key_id = $1 AND organization_id = $2 AND key_type = 'organization_kek' AND status <> 'revoked'`,
		projectRecord.ParentKeyID, organizationID).Scan(&orgRecord.Reference.ID, &orgRecord.Reference.Version,
		&orgRecord.OrganizationID, &orgRecord.ProjectID, &orgRecord.Type, &orgRecord.Status,
		&orgRecord.ParentKeyID, &orgRecord.ParentKeyVersion, &orgRecord.WrappedKey); err != nil {
		return ErrKeyUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("finish project key metadata read: %w", err)
	}
	txDone = true
	orgKey, err := s.unwrapOrganizationKey(ctx, orgRecord)
	if err != nil {
		return err
	}
	defer clear(orgKey)
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: orgRecord.Reference.ID, ParentKeyVersion: orgRecord.Reference.Version,
		ChildKeyID: projectRecord.Reference.ID, ChildKeyVersion: projectRecord.Reference.Version,
		Purpose: "project-encryption-key",
	}
	projectKey, err := cryptography.UnwrapKey(orgKey, projectRecord.WrappedKey, wrapContext)
	if err != nil || len(projectKey) != 32 {
		clear(projectKey)
		return ErrKeyUnavailable
	}
	defer clear(projectKey)
	return use(projectKey, projectRecord.Reference)
}

func (s *Service) unwrapOrganizationKey(ctx context.Context, record KeyRecord) ([]byte, error) {
	rootRef := keyprovider.Reference{ID: record.ParentKeyID, Version: record.ParentKeyVersion}
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: record.OrganizationID,
		ParentKeyID:    rootRef.ID, ParentKeyVersion: rootRef.Version,
		ChildKeyID: record.Reference.ID, ChildKeyVersion: record.Reference.Version,
		Purpose: "organization-kek",
	}
	material, err := s.root.Unwrap(ctx, rootRef, record.WrappedKey, wrapContext)
	if err != nil || len(material) != 32 {
		clear(material)
		return nil, ErrKeyUnavailable
	}
	return material, nil
}

func activeOrganizationKey(ctx context.Context, tx pgx.Tx, organizationID string) (KeyRecord, error) {
	var record KeyRecord
	err := tx.QueryRow(ctx, `SELECT key_id, key_version, organization_id, COALESCE(project_id, ''), key_type,
		status, parent_key_id, parent_key_version, wrapped_key FROM key_records
		WHERE organization_id = $1 AND project_id IS NULL AND key_type = 'organization_kek' AND status = 'active'`,
		organizationID).Scan(&record.Reference.ID, &record.Reference.Version, &record.OrganizationID,
		&record.ProjectID, &record.Type, &record.Status, &record.ParentKeyID,
		&record.ParentKeyVersion, &record.WrappedKey)
	if err != nil {
		return KeyRecord{}, ErrKeyUnavailable
	}
	return record, nil
}

func nextVersion(ctx context.Context, tx pgx.Tx, organizationID, projectID, keyType string) (uint32, error) {
	var maxVersion int64
	var active bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(key_version), 0),
		COALESCE(bool_or(status = 'active'), false) FROM key_records
		WHERE organization_id = $1 AND project_id IS NOT DISTINCT FROM $2 AND key_type = $3`,
		organizationID, nullableProject(projectID), keyType).Scan(&maxVersion, &active)
	if err != nil {
		return 0, fmt.Errorf("read key version state: %w", err)
	}
	if active {
		return 0, errors.New("an active key already exists for this scope")
	}
	if maxVersion >= int64(^uint32(0)) {
		return 0, errors.New("key version space exhausted")
	}
	return uint32(maxVersion + 1), nil
}

func insertRecord(ctx context.Context, tx pgx.Tx, record KeyRecord) error {
	_, err := tx.Exec(ctx, `INSERT INTO key_records (
		key_id, organization_id, project_id, key_type, key_version, status,
		parent_key_id, parent_key_version, wrapping_algorithm, wrapped_key
	) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'AES-256-GCM',$9)`,
		record.Reference.ID, record.OrganizationID, nullableProject(record.ProjectID), record.Type,
		record.Reference.Version, record.Status, record.ParentKeyID, record.ParentKeyVersion, record.WrappedKey)
	if err != nil {
		return fmt.Errorf("persist wrapped key metadata: %w", err)
	}
	return nil
}

func lockScope(ctx context.Context, tx pgx.Tx, keyType, organizationID, projectID string) error {
	hash := sha256.Sum256([]byte(fmt.Sprintf("%d:%s%d:%s%d:%s", len(keyType), keyType, len(organizationID), organizationID, len(projectID), projectID)))
	lockID := int64(binary.BigEndian.Uint64(hash[:8]))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID); err != nil {
		return fmt.Errorf("lock key scope: %w", err)
	}
	return nil
}

func randomKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		clear(key)
		return nil, errors.New("generate key material")
	}
	return key, nil
}

func newReference(version uint32) (Reference, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Reference{}, errors.New("generate key identifier")
	}
	return Reference{ID: hex.EncodeToString(id[:]), Version: version}, nil
}

func validActor(actor Actor) bool {
	return keyIDPattern.MatchString(actor.Type) && keyIDPattern.MatchString(actor.ID) && keyIDPattern.MatchString(actor.RequestID)
}

func nullableProject(projectID string) any {
	if projectID == "" {
		return nil
	}
	return projectID
}

func rollbackOnError(tx pgx.Tx, err *error) {
	if *err == nil {
		return
	}
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	*err = errors.Join(*err, tx.Rollback(rollbackCtx))
}
