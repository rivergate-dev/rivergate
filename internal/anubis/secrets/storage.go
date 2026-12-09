package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

type storedVersion struct {
	VersionID         string
	ProjectKeyID      string
	ProjectKeyVersion uint32
	Envelope          cryptography.Envelope
}

func (s *Service) loadVersion(ctx context.Context, orgID, projectID, environmentID, secretID string, versionNumber int) (storedVersion, error) {
	var row storedVersion
	var format, aadVersion, dekVersion, suiteVersion, keyWrapVersion, kdfVersion, kemVersion int
	err := s.pool.QueryRow(ctx, `SELECT version_id, project_key_id, project_key_version, dek_id, dek_version,
		envelope_format, aad_version, algorithm, crypto_mode, crypto_suite_version, key_wrap_algorithm, key_wrap_version,
		kdf_algorithm, kdf_version, kem_algorithm, kem_version, kem_ciphertext, wrapped_kem_seed,
		COALESCE(kem_seed_key_type,''), COALESCE(kem_seed_key_id,''), COALESCE(kem_seed_key_version,0),
		nonce, ciphertext, wrapped_dek FROM secret_versions v
		JOIN secrets s USING (organization_id, project_id, environment_id, secret_id)
		JOIN environments e USING (organization_id, project_id, environment_id)
		JOIN projects p USING (organization_id, project_id)
		JOIN organizations o USING (organization_id)
		WHERE v.organization_id = $1 AND v.project_id = $2 AND v.environment_id = $3 AND v.secret_id = $4
		AND v.version_number = $5 AND s.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > now())
		AND e.status = 'active' AND p.status = 'active' AND o.status = 'active'`,
		orgID, projectID, environmentID, secretID, versionNumber).Scan(
		&row.VersionID, &row.ProjectKeyID, &row.ProjectKeyVersion, &row.Envelope.DEKID, &dekVersion,
		&format, &aadVersion, &row.Envelope.Algorithm, &row.Envelope.CryptoMode, &suiteVersion,
		&row.Envelope.KeyWrapAlgorithm, &keyWrapVersion, &row.Envelope.KDFAlgorithm, &kdfVersion,
		&row.Envelope.KEMAlgorithm, &kemVersion, &row.Envelope.KEMCiphertext, &row.Envelope.WrappedKEMSeed,
		&row.Envelope.KEMSeedKeyType, &row.Envelope.KEMSeedKeyID, &row.Envelope.KEMSeedKeyVersion,
		&row.Envelope.Nonce, &row.Envelope.Ciphertext, &row.Envelope.WrappedDEK)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedVersion{}, ErrNotFound
	}
	if err != nil {
		return storedVersion{}, ErrUnavailable
	}
	row.Envelope.FormatVersion = uint16(format)
	row.Envelope.AADVersion = uint16(aadVersion)
	row.Envelope.CryptoSuiteVersion = uint16(suiteVersion)
	row.Envelope.KeyWrapVersion = uint16(keyWrapVersion)
	row.Envelope.KDFVersion = uint16(kdfVersion)
	row.Envelope.KEMVersion = uint16(kemVersion)
	row.Envelope.DEKVersion = uint32(dekVersion)
	row.Envelope.ProjectKeyID = row.ProjectKeyID
	row.Envelope.ProjectKeyVersion = row.ProjectKeyVersion
	return row, nil
}

func (s *Service) decryptStoredVersion(ctx context.Context, orgID, projectID, environmentID, secretID string, stored storedVersion) ([]byte, error) {
	resource := resourceContext(orgID, projectID, environmentID, secretID, stored.VersionID, stored.Envelope.FormatVersion)
	keyRef := keymanagement.Reference{ID: stored.ProjectKeyID, Version: stored.ProjectKeyVersion}
	var plaintext []byte
	err := s.keys.WithProjectKeyVersion(ctx, orgID, projectID, keyRef, func(projectKey []byte, _ keymanagement.Reference) error {
		decrypt := func(seedKey []byte, seedRef keymanagement.Reference, seedType string) error {
			var decryptErr error
			plaintext, decryptErr = cryptography.DecryptWithSeedProtector(stored.Envelope, resource, projectKey,
				cryptography.KEMSeedProtector{Type: seedType, ID: seedRef.ID, Version: seedRef.Version, Key: seedKey},
				stored.ProjectKeyID, stored.ProjectKeyVersion)
			return decryptErr
		}
		if stored.Envelope.CryptoSuiteVersion >= 2 && stored.Envelope.CryptoMode != cryptography.CryptoModeClassical {
			seedRef := keymanagement.Reference{ID: stored.Envelope.KEMSeedKeyID, Version: stored.Envelope.KEMSeedKeyVersion}
			return s.keys.WithOrganizationKEKVersion(ctx, orgID, seedRef, func(seedKey []byte, activeRef keymanagement.Reference) error {
				return decrypt(seedKey, activeRef, "organization_kek")
			})
		}
		return decrypt(projectKey, keyRef, "project_key")
	})
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	return plaintext, nil
}

func (s *Service) encrypt(ctx context.Context, orgID, projectID, environmentID, secretID, versionID string, value []byte) (cryptography.Envelope, keymanagement.Reference, error) {
	var result cryptography.Envelope
	var ref keymanagement.Reference
	err := s.keys.WithProjectKey(ctx, orgID, projectID, func(projectKey []byte, active keymanagement.Reference) error {
		resource := resourceContext(orgID, projectID, environmentID, secretID, versionID)
		var err error
		if s.cryptoMode == cryptography.CryptoModeClassical {
			result, err = cryptography.EncryptWithModeAndSeedProtector(value, resource, projectKey,
				active.ID, active.Version, s.cryptoMode, cryptography.KEMSeedProtector{})
		} else {
			err = s.keys.WithOrganizationKEK(ctx, orgID, func(seedKey []byte, seedRef keymanagement.Reference) error {
				result, err = cryptography.EncryptWithModeAndSeedProtector(value, resource, projectKey,
					active.ID, active.Version, s.cryptoMode, cryptography.KEMSeedProtector{
						Type: "organization_kek", ID: seedRef.ID, Version: seedRef.Version, Key: seedKey,
					})
				return err
			})
		}
		ref = active
		return err
	})
	return result, ref, err
}

func insertVersion(ctx context.Context, tx pgx.Tx, orgID, projectID, environmentID, secretID string,
	versionNumber int, versionID string, keyRef keymanagement.Reference, envelope cryptography.Envelope, principalID string) error {
	// Hold a shared row lock through the secret transaction. Project-key
	// activation takes an exclusive update lock, which fences writes that
	// resolved the old active key before rotation began.
	var activeKeyID string
	err := tx.QueryRow(ctx, `SELECT key_id FROM key_records
		WHERE organization_id=$1 AND project_id=$2 AND key_id=$3 AND key_version=$4
		AND key_type='project_key' AND status='active' FOR SHARE`,
		orgID, projectID, keyRef.ID, keyRef.Version).Scan(&activeKeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if envelope.KEMSeedKeyType == "organization_kek" {
		var activeOrgKey string
		if err := tx.QueryRow(ctx, `SELECT key_id FROM key_records WHERE organization_id=$1 AND project_id IS NULL
			AND key_id=$2 AND key_version=$3 AND key_type='organization_kek' AND status='active' FOR SHARE`,
			orgID, envelope.KEMSeedKeyID, envelope.KEMSeedKeyVersion).Scan(&activeOrgKey); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrConflict
			}
			return ErrUnavailable
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO secret_versions (organization_id, project_id, environment_id, secret_id,
		version_number, version_id, envelope_format, aad_version, algorithm, project_key_id, project_key_version,
		dek_id, dek_version, crypto_mode, crypto_suite_version, key_wrap_algorithm, key_wrap_version,
		kdf_algorithm, kdf_version, kem_algorithm, kem_version, kem_ciphertext, wrapped_kem_seed,
		kem_seed_key_type, kem_seed_key_id, kem_seed_key_version,
		nonce, ciphertext, wrapped_dek, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30)`,
		orgID, projectID, environmentID, secretID, versionNumber, versionID, envelope.FormatVersion, envelope.AADVersion,
		envelope.Algorithm, keyRef.ID, keyRef.Version, envelope.DEKID, envelope.DEKVersion,
		envelope.CryptoMode, envelope.CryptoSuiteVersion, envelope.KeyWrapAlgorithm, envelope.KeyWrapVersion,
		envelope.KDFAlgorithm, envelope.KDFVersion, envelope.KEMAlgorithm, envelope.KEMVersion,
		emptyBytesAsNil(envelope.KEMCiphertext), emptyBytesAsNil(envelope.WrappedKEMSeed),
		emptyStringAsNil(envelope.KEMSeedKeyType), emptyStringAsNil(envelope.KEMSeedKeyID), emptyVersionAsNil(envelope.KEMSeedKeyVersion),
		envelope.Nonce, envelope.Ciphertext, envelope.WrappedDEK, principalID)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) validateEnvironment(ctx context.Context, orgID, projectID, environmentID string) error {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM organizations o JOIN projects p USING (organization_id)
		JOIN environments e USING (organization_id, project_id)
		WHERE o.organization_id = $1 AND p.project_id = $2 AND e.environment_id = $3
		AND o.status = 'active' AND p.status = 'active' AND e.status = 'active')`, orgID, projectID, environmentID).Scan(&exists)
	if err != nil {
		return ErrUnavailable
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (s *Service) getSecret(ctx context.Context, orgID, projectID, environmentID, secretID string) (Secret, error) {
	row := s.pool.QueryRow(ctx, `SELECT secret_id, organization_id, project_id, environment_id, name, description,
		secret_type, tags, expires_at, current_version_number, created_by, created_at, updated_at
		FROM secrets WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND secret_id = $4 AND status = 'active'`,
		orgID, projectID, environmentID, secretID)
	item, err := scanSecret(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, ErrUnavailable
	}
	return item, nil
}

type rowScanner interface{ Scan(...any) error }

func scanSecret(row rowScanner) (Secret, error) {
	var item Secret
	var expiresAt *time.Time
	err := row.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.EnvironmentID,
		&item.Name, &item.Description, &item.Type, &item.Tags, &expiresAt, &item.Version,
		&item.CreatedBy, &item.CreatedAt, &item.UpdatedAt)
	item.ExpiresAt = expiresAt
	return item, err
}

func (s *Service) ensureOrganizationKey(ctx context.Context, orgID string, actor keymanagement.Actor) error {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM key_records WHERE organization_id = $1 AND project_id IS NULL AND key_type = 'organization_kek' AND status = 'active')`, orgID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	if _, err := s.keys.CreateOrganizationKEK(ctx, orgID, actor); err != nil {
		if queryErr := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM key_records WHERE organization_id = $1 AND project_id IS NULL AND key_type = 'organization_kek' AND status = 'active')`, orgID).Scan(&exists); queryErr == nil && exists {
			return nil
		}
		return err
	}
	return nil
}

func (s *Service) ensureProjectKey(ctx context.Context, orgID, projectID string, actor keymanagement.Actor) error {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM key_records WHERE organization_id = $1 AND project_id = $2 AND key_type = 'project_key' AND status = 'active')`, orgID, projectID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	if _, err := s.keys.CreateProjectKey(ctx, orgID, projectID, actor); err != nil {
		if queryErr := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM key_records WHERE organization_id = $1 AND project_id = $2 AND key_type = 'project_key' AND status = 'active')`, orgID, projectID).Scan(&exists); queryErr == nil && exists {
			return nil
		}
		return err
	}
	return nil
}

func (s *Service) authorize(ctx context.Context, principalID, orgID string, scope authorization.ScopeType, scopeID string, action authorization.Action, eventAction string) error {
	allowed, err := s.identities.Authorize(ctx, principalID, orgID, scope, scopeID, action)
	if err != nil {
		return ErrUnavailable
	}
	if !allowed {
		return s.deny(ctx, orgID, principalID, eventAction, httpResourceType(scope), httpResourceID(scopeID))
	}
	return nil
}

func (s *Service) deny(ctx context.Context, orgID, principalID, action, resourceType, resourceID string) error {
	requestID := requestIDFromContext(ctx)
	actorType, typeErr := s.identities.PrincipalAuditActorType(ctx, principalID)
	if typeErr != nil {
		return ErrUnavailable
	}
	err := s.audit.Append(ctx, audit.Event{Organization: orgID, ActorType: actorType, ActorID: principalID,
		Action: action, ResourceType: resourceType, ResourceID: resourceID,
		Outcome: "denied", RequestID: requestID})
	if err != nil {
		return ErrUnavailable
	}
	return ErrForbidden
}

func (s *Service) record(ctx context.Context, orgID, principalID, action, resourceType, resourceID, outcome string) error {
	actorType, typeErr := s.identities.PrincipalAuditActorType(ctx, principalID)
	if typeErr != nil {
		return ErrUnavailable
	}
	err := s.audit.Append(ctx, audit.Event{Organization: orgID, ActorType: actorType, ActorID: principalID,
		Action: action, ResourceType: resourceType, ResourceID: resourceID, Outcome: outcome, RequestID: requestIDFromContext(ctx)})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

type requestIDKey struct{}

func withRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}
func requestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		return id
	}
	return "missing-request-id"
}

func resourceContext(orgID, projectID, environmentID, secretID, versionID string, format ...uint16) cryptography.ResourceContext {
	version := cryptography.EnvelopeFormatVersion
	if len(format) > 0 && format[0] > 0 {
		version = format[0]
	}
	return cryptography.ResourceContext{OrganizationID: orgID, ProjectID: projectID, EnvironmentID: environmentID, SecretID: secretID, VersionID: versionID, FormatVersion: version}
}

func emptyBytesAsNil(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}
	return value
}

func emptyStringAsNil(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func emptyVersionAsNil(value uint32) any {
	if value == 0 {
		return nil
	}
	return value
}

func validateSecretInput(input SecretInput) error {
	if err := validateSecretMetadata(input); err != nil {
		return err
	}
	return validateSecretValue(input.Type, []byte(input.Value))
}

func validateSecretMetadata(input SecretInput) error {
	if !secretNamePattern.MatchString(input.Name) || len(input.Description) > 2048 || !validSecretType(input.Type) || len(input.Tags) > 32 {
		return ErrInvalid
	}
	for _, tag := range input.Tags {
		if !tagPattern.MatchString(tag) {
			return ErrInvalid
		}
	}
	return nil
}

func validateSecretValue(secretType string, value []byte) error {
	if len(value) > maxSecretSize || (secretType == "json" && !json.Valid(value)) {
		return ErrInvalid
	}
	return nil
}

func validSecretType(value string) bool {
	switch value {
	case "generic", "database", "api_key", "password", "certificate", "json":
		return true
	}
	return false
}

func validMemberRole(role authorization.Role) bool {
	switch role {
	case authorization.Owner, authorization.Admin, authorization.Developer, authorization.SecretReader,
		authorization.Auditor, authorization.Operator, authorization.Machine:
		return true
	default:
		return false
	}
}

func validPolicyRole(role authorization.Role) bool {
	return validMemberRole(role) && role != authorization.Machine
}

func validComponent(value string) bool { return componentPattern.MatchString(value) }
func normalizedTags(tags []string) []string {
	if tags == nil {
		return []string{}
	}
	return tags
}
func normalizeLimit(value int) int {
	if value < 1 {
		return 50
	}
	if value > 100 {
		return 100
	}
	return value
}

func randomID() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func httpResourceType(scope authorization.ScopeType) string { return string(scope) }
func httpResourceID(id string) string {
	if id == "" {
		return "unknown"
	}
	return id
}
