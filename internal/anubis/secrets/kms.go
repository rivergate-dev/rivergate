package secrets

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	cryptography "github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	keymanagement "github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

const maxKMSContextSize = 1024

var kmsNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,127}$`)

type KMSKeyMetadata struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	ActiveVersion  uint32    `json:"active_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type KMSEnvelope struct {
	FormatVersion uint16 `json:"format_version"`
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"key_id"`
	KeyVersion    uint32 `json:"key_version"`
	Nonce         []byte `json:"nonce"`
	Ciphertext    []byte `json:"ciphertext"`
	Context       string `json:"context,omitempty"`
}

type KMSDataKey struct {
	KeyID        string `json:"key_id"`
	KeyVersion   uint32 `json:"key_version"`
	PlaintextKey []byte `json:"plaintext_key"`
	EncryptedKey []byte `json:"encrypted_key"`
	KeyIDForDEK  string `json:"data_key_id"`
}

type kmsKeyVersion struct {
	KeyID             string
	Version           uint32
	OrganizationID    string
	ProjectID         string
	Status            string
	ProjectKeyID      string
	ProjectKeyVersion uint32
	WrappedKey        []byte
}

func (s *Service) CreateKMSKey(ctx context.Context, principalID, organizationID, projectID, name string) (KMSKeyMetadata, error) {
	if !kmsNamePattern.MatchString(name) {
		return KMSKeyMetadata{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.ManageKeys, "kms.key.create"); err != nil {
		return KMSKeyMetadata{}, err
	}
	keyID, err := randomID()
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	material := make([]byte, cryptography.AES256KeySize)
	defer clear(material)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	var projectRef keymanagement.Reference
	var wrapped []byte
	err = s.keys.WithProjectKey(ctx, organizationID, projectID, func(projectKey []byte, ref keymanagement.Reference) error {
		projectRef = ref
		var wrapErr error
		wrapped, wrapErr = cryptography.WrapKey(projectKey, material, cryptography.KeyWrapContext{
			OrganizationID: organizationID, ProjectID: projectID,
			ParentKeyID: ref.ID, ParentKeyVersion: ref.Version,
			ChildKeyID: keyID, ChildKeyVersion: 1, Purpose: "anubis-kms-key",
		})
		return wrapErr
	})
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	defer clear(wrapped)
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var activeProjectKey string
	err = tx.QueryRow(ctx, `SELECT key_id FROM key_records WHERE organization_id=$1 AND project_id=$2
		AND key_id=$3 AND key_version=$4 AND key_type='project_key' AND status='active' FOR SHARE`,
		organizationID, projectID, projectRef.ID, projectRef.Version).Scan(&activeProjectKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return KMSKeyMetadata{}, ErrConflict
	}
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO anubis_kms_keys
		(key_id,organization_id,project_id,name,status,active_version,created_by)
		VALUES ($1,$2,$3,$4,'enabled',1,$5)`, keyID, organizationID, projectID, name, principalID)
	if err != nil {
		return KMSKeyMetadata{}, ErrConflict
	}
	_, err = tx.Exec(ctx, `INSERT INTO anubis_kms_key_versions
		(key_id,version,organization_id,project_id,status,project_key_id,project_key_version,wrapped_key)
		VALUES ($1,1,$2,$3,'active',$4,$5,$6)`, keyID, organizationID, projectID, projectRef.ID, projectRef.Version, wrapped)
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.key.create", "kms-key", keyID, "success"); err != nil {
		return KMSKeyMetadata{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	return KMSKeyMetadata{ID: keyID, OrganizationID: organizationID, ProjectID: projectID,
		Name: name, Status: "enabled", ActiveVersion: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}, nil
}

func (s *Service) ListKMSKeys(ctx context.Context, principalID, organizationID, projectID string) ([]KMSKeyMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.ReadMetadata, "kms.key.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT key_id,organization_id,project_id,name,status,active_version,created_at,updated_at
		FROM anubis_kms_keys WHERE organization_id=$1 AND project_id=$2 ORDER BY name`, organizationID, projectID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]KMSKeyMetadata, 0)
	for rows.Next() {
		var item KMSKeyMetadata
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Name, &item.Status,
			&item.ActiveVersion, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, organizationID, principalID, "kms.key.list", "kms-project", projectID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) RotateKMSKey(ctx context.Context, principalID, organizationID, projectID, keyID string) (KMSKeyMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.ManageKeys, "kms.key.rotate"); err != nil {
		return KMSKeyMetadata{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var item KMSKeyMetadata
	err = tx.QueryRow(ctx, `SELECT key_id,organization_id,project_id,name,status,active_version,created_at,updated_at
		FROM anubis_kms_keys WHERE key_id=$1 AND organization_id=$2 AND project_id=$3 FOR UPDATE`,
		keyID, organizationID, projectID).Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Name,
		&item.Status, &item.ActiveVersion, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return KMSKeyMetadata{}, ErrNotFound
	}
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if item.Status != "enabled" || item.ActiveVersion >= 2147483647 {
		return KMSKeyMetadata{}, ErrConflict
	}
	nextVersion := item.ActiveVersion + 1
	material := make([]byte, cryptography.AES256KeySize)
	defer clear(material)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	var projectRef keymanagement.Reference
	var wrapped []byte
	err = s.keys.WithProjectKey(ctx, organizationID, projectID, func(projectKey []byte, ref keymanagement.Reference) error {
		projectRef = ref
		var wrapErr error
		wrapped, wrapErr = cryptography.WrapKey(projectKey, material, cryptography.KeyWrapContext{
			OrganizationID: organizationID, ProjectID: projectID,
			ParentKeyID: ref.ID, ParentKeyVersion: ref.Version,
			ChildKeyID: keyID, ChildKeyVersion: nextVersion, Purpose: "anubis-kms-key",
		})
		return wrapErr
	})
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	defer clear(wrapped)
	var activeProjectKey string
	err = tx.QueryRow(ctx, `SELECT key_id FROM key_records WHERE organization_id=$1 AND project_id=$2
		AND key_id=$3 AND key_version=$4 AND key_type='project_key' AND status='active' FOR SHARE`,
		organizationID, projectID, projectRef.ID, projectRef.Version).Scan(&activeProjectKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return KMSKeyMetadata{}, ErrConflict
	}
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE anubis_kms_key_versions SET status='retained'
		WHERE key_id=$1 AND version=$2 AND status='active'`, keyID, item.ActiveVersion); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO anubis_kms_key_versions
		(key_id,version,organization_id,project_id,status,project_key_id,project_key_version,wrapped_key)
		VALUES ($1,$2,$3,$4,'active',$5,$6,$7)`, keyID, nextVersion, organizationID, projectID, projectRef.ID, projectRef.Version, wrapped); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE anubis_kms_keys SET active_version=$2,updated_at=now() WHERE key_id=$1`, keyID, nextVersion); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.key.rotate", "kms-key", keyID, "success"); err != nil {
		return KMSKeyMetadata{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	item.ActiveVersion, item.UpdatedAt = nextVersion, time.Now().UTC()
	return item, nil
}

func (s *Service) SetKMSKeyStatus(ctx context.Context, principalID, organizationID, projectID, keyID, status string) (KMSKeyMetadata, error) {
	if status != "enabled" && status != "disabled" {
		return KMSKeyMetadata{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.ManageKeys, "kms.key.status"); err != nil {
		return KMSKeyMetadata{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var item KMSKeyMetadata
	err = tx.QueryRow(ctx, `UPDATE anubis_kms_keys SET status=$4,updated_at=now()
		WHERE key_id=$1 AND organization_id=$2 AND project_id=$3 AND status<>'destroyed'
		RETURNING key_id,organization_id,project_id,name,status,active_version,created_at,updated_at`,
		keyID, organizationID, projectID, status).Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Name,
		&item.Status, &item.ActiveVersion, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return KMSKeyMetadata{}, ErrNotFound
	}
	if err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.key.status", "kms-key", keyID, status); err != nil {
		return KMSKeyMetadata{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return KMSKeyMetadata{}, ErrUnavailable
	}
	return item, nil
}

func (s *Service) DestroyKMSKey(ctx context.Context, principalID, organizationID, projectID, keyID string) error {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.ManageKeys, "kms.key.destroy"); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM anubis_kms_keys
		WHERE key_id=$1 AND organization_id=$2 AND project_id=$3 FOR UPDATE`, keyID, organizationID, projectID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if status != "disabled" {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE anubis_kms_key_versions SET status='destroyed',wrapped_key=NULL,destroyed_at=now()
		WHERE key_id=$1 AND status<>'destroyed'`, keyID); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE anubis_kms_keys SET status='destroyed',updated_at=now() WHERE key_id=$1`, keyID); err != nil {
		return ErrUnavailable
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.key.destroy", "kms-key", keyID, "success"); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) EncryptKMS(ctx context.Context, principalID, organizationID, projectID, keyID string, plaintext []byte, contextValue string) (KMSEnvelope, error) {
	if len(plaintext) > cryptography.MaxPlaintextSize || len(contextValue) > maxKMSContextSize {
		return KMSEnvelope{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.UseKeys, "kms.encrypt"); err != nil {
		return KMSEnvelope{}, err
	}
	tx, version, material, err := s.loadKMSKeyForUse(ctx, organizationID, projectID, keyID, 0)
	if err != nil {
		return KMSEnvelope{}, err
	}
	defer tx.Rollback(context.Background())
	defer clear(material)
	block, err := aes.NewCipher(material)
	if err != nil {
		return KMSEnvelope{}, ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return KMSEnvelope{}, ErrUnavailable
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return KMSEnvelope{}, ErrUnavailable
	}
	aad, err := kmsAAD(organizationID, projectID, keyID, version.Version, contextValue)
	if err != nil {
		return KMSEnvelope{}, ErrInvalid
	}
	envelope := KMSEnvelope{FormatVersion: 1, Algorithm: cryptography.AlgorithmAES256GCM,
		KeyID: keyID, KeyVersion: version.Version, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, aad), Context: contextValue}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.encrypt", "kms-key", keyID, "success"); err != nil {
		return KMSEnvelope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return KMSEnvelope{}, ErrUnavailable
	}
	return envelope, nil
}

func (s *Service) DecryptKMS(ctx context.Context, principalID, organizationID, projectID string, envelope KMSEnvelope) ([]byte, error) {
	if envelope.FormatVersion != 1 || envelope.Algorithm != cryptography.AlgorithmAES256GCM || envelope.KeyID == "" || envelope.KeyVersion == 0 || len(envelope.Nonce) != 12 ||
		len(envelope.Ciphertext) < 16 || len(envelope.Ciphertext) > cryptography.MaxPlaintextSize+16 || len(envelope.Context) > maxKMSContextSize {
		return nil, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.UseKeys, "kms.decrypt"); err != nil {
		return nil, err
	}
	tx, version, material, err := s.loadKMSKeyForUse(ctx, organizationID, projectID, envelope.KeyID, envelope.KeyVersion)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	defer clear(material)
	block, err := aes.NewCipher(material)
	if err != nil {
		return nil, ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrUnavailable
	}
	aad, err := kmsAAD(organizationID, projectID, envelope.KeyID, version.Version, envelope.Context)
	if err != nil {
		return nil, ErrInvalid
	}
	plaintext, err := aead.Open(nil, envelope.Nonce, envelope.Ciphertext, aad)
	if err != nil {
		if auditErr := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.decrypt", "kms-key", envelope.KeyID, "failure"); auditErr == nil {
			_ = tx.Commit(ctx)
		}
		return nil, ErrInvalid
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.decrypt", "kms-key", envelope.KeyID, "success"); err != nil {
		clear(plaintext)
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		clear(plaintext)
		return nil, ErrUnavailable
	}
	return plaintext, nil
}

func (s *Service) GenerateKMSDataKey(ctx context.Context, principalID, organizationID, projectID, keyID string) (KMSDataKey, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.UseKeys, "kms.data_key.generate"); err != nil {
		return KMSDataKey{}, err
	}
	tx, version, material, err := s.loadKMSKeyForUse(ctx, organizationID, projectID, keyID, 0)
	if err != nil {
		return KMSDataKey{}, err
	}
	defer tx.Rollback(context.Background())
	defer clear(material)
	dek := make([]byte, cryptography.AES256KeySize)
	defer clear(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return KMSDataKey{}, ErrUnavailable
	}
	dekID, err := randomID()
	if err != nil {
		return KMSDataKey{}, ErrUnavailable
	}
	wrapper, err := cryptography.WrapKey(material, dek, cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: keyID, ParentKeyVersion: version.Version,
		ChildKeyID: dekID, ChildKeyVersion: 1, Purpose: "kms-data-key",
	})
	if err != nil {
		return KMSDataKey{}, ErrUnavailable
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.data_key.generate", "kms-key", keyID, "success"); err != nil {
		clear(wrapper)
		return KMSDataKey{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		clear(wrapper)
		return KMSDataKey{}, ErrUnavailable
	}
	return KMSDataKey{KeyID: keyID, KeyVersion: version.Version, PlaintextKey: append([]byte(nil), dek...),
		EncryptedKey: wrapper, KeyIDForDEK: dekID}, nil
}

func (s *Service) DecryptKMSDataKey(ctx context.Context, principalID, organizationID, projectID, keyID string,
	versionNumber uint32, dataKeyID string, wrapped []byte) ([]byte, error) {
	if versionNumber == 0 || dataKeyID == "" || len(wrapped) != 61 {
		return nil, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID, authorization.UseKeys, "kms.data_key.decrypt"); err != nil {
		return nil, err
	}
	tx, version, material, err := s.loadKMSKeyForUse(ctx, organizationID, projectID, keyID, versionNumber)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	defer clear(material)
	dek, err := cryptography.UnwrapKey(material, wrapped, cryptography.KeyWrapContext{
		OrganizationID: organizationID, ProjectID: projectID,
		ParentKeyID: keyID, ParentKeyVersion: version.Version,
		ChildKeyID: dataKeyID, ChildKeyVersion: 1, Purpose: "kms-data-key",
	})
	if err != nil || len(dek) != cryptography.AES256KeySize {
		clear(dek)
		if auditErr := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.data_key.decrypt", "kms-key", keyID, "failure"); auditErr == nil {
			_ = tx.Commit(ctx)
		}
		return nil, ErrInvalid
	}
	if err := s.appendKMSAudit(ctx, tx, principalID, organizationID, "kms.data_key.decrypt", "kms-key", keyID, "success"); err != nil {
		clear(dek)
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		clear(dek)
		return nil, ErrUnavailable
	}
	return dek, nil
}

// loadKMSKeyForUse holds a share lock until the caller's audit event commits,
// so disablement and destruction take effect after in-flight operations finish.
func (s *Service) loadKMSKeyForUse(ctx context.Context, organizationID, projectID, keyID string, requestedVersion uint32) (pgx.Tx, kmsKeyVersion, []byte, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, kmsKeyVersion{}, nil, ErrUnavailable
	}
	var keyStatus string
	err = tx.QueryRow(ctx, `SELECT status FROM anubis_kms_keys WHERE key_id=$1 AND organization_id=$2 AND project_id=$3 FOR SHARE`,
		keyID, organizationID, projectID).Scan(&keyStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = tx.Rollback(ctx)
		return nil, kmsKeyVersion{}, nil, ErrNotFound
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, kmsKeyVersion{}, nil, ErrUnavailable
	}
	if keyStatus != "enabled" {
		_ = tx.Rollback(ctx)
		return nil, kmsKeyVersion{}, nil, ErrConflict
	}
	query := `SELECT v.key_id,v.version,v.organization_id,v.project_id,v.status,v.project_key_id,v.project_key_version,v.wrapped_key
		FROM anubis_kms_key_versions v JOIN anubis_kms_keys k USING (key_id)
		WHERE v.key_id=$1 AND v.organization_id=$2 AND v.project_id=$3 AND v.status IN ('active','retained')
		AND k.active_version=v.version FOR SHARE OF v`
	args := []any{keyID, organizationID, projectID}
	if requestedVersion != 0 {
		query = `SELECT v.key_id,v.version,v.organization_id,v.project_id,v.status,v.project_key_id,v.project_key_version,v.wrapped_key
			FROM anubis_kms_key_versions v JOIN anubis_kms_keys k USING (key_id)
			WHERE v.key_id=$1 AND v.organization_id=$2 AND v.project_id=$3 AND v.version=$4 AND v.status IN ('active','retained') FOR SHARE OF v`
		args = append(args, requestedVersion)
	}
	var record kmsKeyVersion
	err = tx.QueryRow(ctx, query, args...).Scan(&record.KeyID, &record.Version, &record.OrganizationID, &record.ProjectID,
		&record.Status, &record.ProjectKeyID, &record.ProjectKeyVersion, &record.WrappedKey)
	if err != nil {
		_ = tx.Rollback(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, kmsKeyVersion{}, nil, ErrNotFound
		}
		return nil, kmsKeyVersion{}, nil, ErrUnavailable
	}
	ref := keymanagement.Reference{ID: record.ProjectKeyID, Version: record.ProjectKeyVersion}
	var material []byte
	err = s.keys.WithProjectKeyVersion(ctx, organizationID, projectID, ref, func(projectKey []byte, _ keymanagement.Reference) error {
		var unwrapErr error
		material, unwrapErr = cryptography.UnwrapKey(projectKey, record.WrappedKey, cryptography.KeyWrapContext{
			OrganizationID: organizationID, ProjectID: projectID,
			ParentKeyID: record.ProjectKeyID, ParentKeyVersion: record.ProjectKeyVersion,
			ChildKeyID: keyID, ChildKeyVersion: record.Version, Purpose: "anubis-kms-key",
		})
		return unwrapErr
	})
	clear(record.WrappedKey)
	if err != nil || len(material) != cryptography.AES256KeySize {
		clear(material)
		_ = tx.Rollback(ctx)
		return nil, kmsKeyVersion{}, nil, ErrUnavailable
	}
	return tx, record, material, nil
}

func (s *Service) appendKMSAudit(ctx context.Context, tx pgx.Tx, principalID, organizationID, action, resourceType, resourceID, outcome string) error {
	actorType, err := s.identities.PrincipalAuditActorType(ctx, principalID)
	if err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: actorType, ActorID: principalID, Action: action, ResourceType: resourceType,
		ResourceID: resourceID, Outcome: outcome, RequestID: requestIDFromContext(ctx)}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func kmsAAD(organizationID, projectID, keyID string, version uint32, contextValue string) ([]byte, error) {
	if len(contextValue) > maxKMSContextSize {
		return nil, errors.New("KMS context exceeds size limit")
	}
	var b bytes.Buffer
	b.WriteString("RIVERGATE-ANUBIS-KMS-AAD\x00")
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	for _, value := range []string{organizationID, projectID, keyID, contextValue} {
		if len(value) > 65535 {
			return nil, errors.New("KMS associated-data field exceeds size limit")
		}
		_ = binary.Write(&b, binary.BigEndian, uint16(len(value)))
		b.WriteString(value)
	}
	if version == 0 {
		return nil, errors.New("KMS key version is required")
	}
	_ = binary.Write(&b, binary.BigEndian, version)
	return b.Bytes(), nil
}
