package secrets

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

func (s *Service) CreateSecret(ctx context.Context, principalID, orgID, projectID, environmentID string, input SecretInput, requestID string) (Secret, error) {
	if err := validateSecretInput(input); err != nil {
		return Secret{}, err
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Environment, environmentID, authorization.WriteSecret, "secret.create"); err != nil {
		return Secret{}, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return Secret{}, err
	}
	secretID, err := randomID()
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	versionID, err := randomID()
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	value := []byte(input.Value)
	defer clear(value)
	envelope, keyRef, err := s.encrypt(ctx, orgID, projectID, environmentID, secretID, versionID, value)
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	tags := normalizedTags(input.Tags)
	_, err = tx.Exec(ctx, `INSERT INTO secrets (organization_id, project_id, environment_id, secret_id,
		name, description, secret_type, tags, expires_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		orgID, projectID, environmentID, secretID, input.Name, input.Description, input.Type, tags, input.ExpiresAt, principalID)
	if err != nil {
		return Secret{}, ErrConflict
	}
	if err := insertVersion(ctx, tx, orgID, projectID, environmentID, secretID, 1, versionID, keyRef, envelope, principalID); err != nil {
		return Secret{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE secrets SET current_version_number = 1 WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4`, orgID, projectID, environmentID, secretID); err != nil {
		return Secret{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "secret.create",
		ResourceType: "secret", ResourceID: secretID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Secret{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Secret{}, ErrUnavailable
	}
	return s.getSecret(ctx, orgID, projectID, environmentID, secretID)
}

func (s *Service) UpdateSecret(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, input SecretInput, requestID string) (Secret, error) {
	return s.writeNewVersion(ctx, principalID, orgID, projectID, environmentID, secretID, input, requestID, "secret.update")
}

func (s *Service) Rollback(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, versionNumber int, requestID string) (Secret, error) {
	if versionNumber < 1 {
		return Secret{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.WriteSecret, "secret.rollback"); err != nil {
		return Secret{}, err
	}
	allowed, err := s.identities.Authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.ReadValue)
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	if !allowed {
		return Secret{}, s.deny(ctx, orgID, principalID, "secret.rollback", "secret", secretID)
	}
	old, err := s.loadVersion(ctx, orgID, projectID, environmentID, secretID, versionNumber)
	if err != nil {
		return Secret{}, err
	}
	var plaintext []byte
	keyRef := keymanagement.Reference{ID: old.ProjectKeyID, Version: old.ProjectKeyVersion}
	err = s.keys.WithProjectKeyVersion(ctx, orgID, projectID, keyRef, func(projectKey []byte, _ keymanagement.Reference) error {
		var decryptErr error
		plaintext, decryptErr = cryptography.Decrypt(old.Envelope, resourceContext(orgID, projectID, environmentID, secretID, old.VersionID, old.Envelope.FormatVersion), projectKey, old.ProjectKeyID, old.ProjectKeyVersion)
		return decryptErr
	})
	if err != nil {
		clear(plaintext)
		_ = s.record(ctx, orgID, principalID, "secret.rollback", "secret-version", old.VersionID, "failure")
		return Secret{}, ErrUnavailable
	}
	defer clear(plaintext)
	metadata, err := s.getSecret(ctx, orgID, projectID, environmentID, secretID)
	if err != nil {
		return Secret{}, err
	}
	input := SecretInput{Name: metadata.Name, Description: metadata.Description, Type: metadata.Type, Tags: metadata.Tags, ExpiresAt: metadata.ExpiresAt}
	return s.writeNewVersionValue(ctx, principalID, orgID, projectID, environmentID, secretID, input, plaintext, requestID, "secret.rollback")
}

func (s *Service) writeNewVersion(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, input SecretInput, requestID, action string) (Secret, error) {
	if err := validateSecretInput(input); err != nil {
		return Secret{}, err
	}
	value := []byte(input.Value)
	defer clear(value)
	return s.writeNewVersionValue(ctx, principalID, orgID, projectID, environmentID, secretID, input, value, requestID, action)
}

func (s *Service) writeNewVersionValue(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string,
	input SecretInput, value []byte, requestID, action string) (Secret, error) {
	if err := validateSecretMetadata(input); err != nil {
		return Secret{}, err
	}
	if err := validateSecretValue(input.Type, value); err != nil {
		return Secret{}, err
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.WriteSecret, action); err != nil {
		return Secret{}, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return Secret{}, err
	}
	versionID, err := randomID()
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	envelope, keyRef, err := s.encrypt(ctx, orgID, projectID, environmentID, secretID, versionID, value)
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var current int
	err = tx.QueryRow(ctx, `SELECT current_version_number FROM secrets
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4 AND status = 'active'
		FOR UPDATE`, orgID, projectID, environmentID, secretID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil || current < 1 || current == int(^uint(0)>>1) {
		return Secret{}, ErrUnavailable
	}
	next := current + 1
	tags := normalizedTags(input.Tags)
	if err := insertVersion(ctx, tx, orgID, projectID, environmentID, secretID, next, versionID, keyRef, envelope, principalID); err != nil {
		return Secret{}, err
	}
	_, err = tx.Exec(ctx, `UPDATE secrets SET name = $5, description = $6, secret_type = $7, tags = $8,
		expires_at = $9, current_version_number = $10, updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4 AND status = 'active'`,
		orgID, projectID, environmentID, secretID, input.Name, input.Description, input.Type, tags, input.ExpiresAt, next)
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: action,
		ResourceType: "secret", ResourceID: secretID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Secret{}, ErrUnavailable
	}
	if action == "secret.update" {
		rows, err := tx.Query(ctx, `UPDATE secret_rotation_requests SET status='completed',
			completed_version_number=$5,completed_at=now() WHERE organization_id=$1 AND project_id=$2
			AND environment_id=$3 AND secret_id=$4 AND status='pending' RETURNING rotation_request_id`,
			orgID, projectID, environmentID, secretID, next)
		if err != nil {
			return Secret{}, ErrUnavailable
		}
		var requestIDs []string
		for rows.Next() {
			var rotationRequestID string
			if err := rows.Scan(&rotationRequestID); err != nil {
				rows.Close()
				return Secret{}, ErrUnavailable
			}
			requestIDs = append(requestIDs, rotationRequestID)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return Secret{}, ErrUnavailable
		}
		for _, rotationRequestID := range requestIDs {
			if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: orgID,
				ActorType: "human", ActorID: principalID, Action: "secret.rotation.complete",
				ResourceType: "secret-rotation-request", ResourceID: rotationRequestID,
				Outcome: "success", RequestID: requestID}); err != nil {
				return Secret{}, ErrUnavailable
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Secret{}, ErrUnavailable
	}
	return s.getSecret(ctx, orgID, projectID, environmentID, secretID)
}

func (s *Service) GetSecretMetadata(ctx context.Context, principalID, orgID, projectID, environmentID, secretID, requestID string) (Secret, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.ReadMetadata, "secret.metadata.read"); err != nil {
		return Secret{}, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return Secret{}, err
	}
	item, err := s.getSecret(ctx, orgID, projectID, environmentID, secretID)
	if err != nil {
		return Secret{}, err
	}
	if err := s.record(ctx, orgID, principalID, "secret.metadata.read", "secret", secretID, "success"); err != nil {
		return Secret{}, err
	}
	return item, nil
}

func (s *Service) ListSecrets(ctx context.Context, principalID, orgID, projectID, environmentID, cursor string, limit int, requestID string) ([]Secret, string, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Environment, environmentID, authorization.ReadMetadata, "secret.list"); err != nil {
		return nil, "", err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return nil, "", err
	}
	limit = normalizeLimit(limit)
	rows, err := s.pool.Query(ctx, `SELECT secret_id, organization_id, project_id, environment_id, name, description,
		secret_type, tags, expires_at, current_version_number, created_by, created_at, updated_at
		FROM secrets WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND status = 'active'
		AND ($4 = '' OR secret_id > $4) ORDER BY secret_id LIMIT $5`, orgID, projectID, environmentID, cursor, limit+1)
	if err != nil {
		return nil, "", ErrUnavailable
	}
	defer rows.Close()
	items := make([]Secret, 0, limit)
	for rows.Next() {
		item, err := scanSecret(rows)
		if err != nil {
			return nil, "", ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, "", ErrUnavailable
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = items[len(items)-1].ID
	}
	if err := s.record(ctx, orgID, principalID, "secret.list", "environment", environmentID, "success"); err != nil {
		return nil, "", err
	}
	return items, next, nil
}

func (s *Service) ListVersions(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, before, limit int, requestID string) ([]Version, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.ReadMetadata, "secret.versions.list"); err != nil {
		return nil, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return nil, err
	}
	if _, err := s.getSecret(ctx, orgID, projectID, environmentID, secretID); err != nil {
		return nil, err
	}
	limit = normalizeLimit(limit)
	rows, err := s.pool.Query(ctx, `SELECT version_id, version_number, created_by, created_at FROM secret_versions
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4
		AND ($5 <= 0 OR version_number < $5) ORDER BY version_number DESC LIMIT $6`,
		orgID, projectID, environmentID, secretID, before, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]Version, 0)
	for rows.Next() {
		var item Version
		if err := rows.Scan(&item.ID, &item.Number, &item.CreatedBy, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "secret.versions.list", "secret", secretID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) ReadVersion(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, versionNumber int, requestID string) (string, error) {
	plaintext, err := s.ReadVersionBytes(ctx, principalID, orgID, projectID, environmentID, secretID, versionNumber, requestID)
	if err != nil {
		return "", err
	}
	defer clear(plaintext)
	return string(plaintext), nil
}

// ReadVersionBytes is for trusted in-process consumers that must minimize the
// lifetime of decrypted secret material. HTTP handlers should use ReadVersion.
func (s *Service) ReadVersionBytes(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string, versionNumber int, requestID string) ([]byte, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.ReadValue, "secret.read"); err != nil {
		return nil, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return nil, err
	}
	stored, err := s.loadVersion(ctx, orgID, projectID, environmentID, secretID, versionNumber)
	if err != nil {
		return nil, err
	}
	auditService, err := audit.NewService(s.audit)
	if err != nil {
		return nil, ErrUnavailable
	}
	actorType, err := s.identities.PrincipalAuditActorType(ctx, principalID)
	if err != nil {
		return nil, ErrUnavailable
	}
	var plaintext []byte
	plaintext, err = auditService.ReadSecret(ctx, audit.Event{
		Organization: orgID, ActorType: actorType, ActorID: principalID, Action: "secret.read",
		ResourceType: "secret-version", ResourceID: stored.VersionID, Outcome: "success", RequestID: requestID,
	}, func(ctx context.Context) ([]byte, error) {
		var value []byte
		keyRef := keymanagement.Reference{ID: stored.ProjectKeyID, Version: stored.ProjectKeyVersion}
		useErr := s.keys.WithProjectKeyVersion(ctx, orgID, projectID, keyRef, func(projectKey []byte, _ keymanagement.Reference) error {
			var decryptErr error
			value, decryptErr = cryptography.Decrypt(stored.Envelope, resourceContext(orgID, projectID, environmentID, secretID, stored.VersionID, stored.Envelope.FormatVersion), projectKey, stored.ProjectKeyID, stored.ProjectKeyVersion)
			return decryptErr
		})
		if useErr != nil {
			clear(value)
			return nil, useErr
		}
		return value, nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return plaintext, nil
}

func (s *Service) DeleteSecret(ctx context.Context, principalID, orgID, projectID, environmentID, secretID, requestID string) error {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.WriteSecret, "secret.delete"); err != nil {
		return err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	command, err := tx.Exec(ctx, `UPDATE secrets SET status = 'deleted', deleted_at = now(), updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4 AND status = 'active'`,
		orgID, projectID, environmentID, secretID)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM secret_rotation_policies WHERE organization_id=$1 AND project_id=$2
		AND environment_id=$3 AND secret_id=$4`, orgID, projectID, environmentID, secretID); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE secret_rotation_requests SET status='cancelled'
		WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4 AND status='pending'`,
		orgID, projectID, environmentID, secretID); err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "secret.delete",
		ResourceType: "secret", ResourceID: secretID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}
