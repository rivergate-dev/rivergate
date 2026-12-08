package dynamiccredentials

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

var (
	ErrLeaseNotFound     = errors.New("dynamic credential lease not found")
	ErrLeaseConflict     = errors.New("dynamic credential lease conflicts with existing state")
	ErrIdempotencyReplay = errors.New("dynamic credential operation already used this idempotency key")
)

type LeaseMetadata struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      string     `json:"project_id"`
	ProviderID     string     `json:"provider_id"`
	PrincipalID    string     `json:"principal_id"`
	Status         string     `json:"status"`
	ExpiresAt      time.Time  `json:"expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

type IssuedCredential struct {
	Lease     LeaseMetadata
	Target    Target
	Username  string
	Password  []byte
	ExpiresAt time.Time
}

func (IssuedCredential) String() string   { return "<dynamic credential redacted>" }
func (IssuedCredential) GoString() string { return "<dynamic credential redacted>" }

type leaseOperation struct {
	LeaseMetadata
	IdempotencyHash [32]byte
	Fingerprint     [32]byte
	OriginalStatus  string
	ActorID         string
}

func (s *Service) IssueLease(ctx context.Context, organizationID, projectID, providerID, principalID,
	requestID, idempotencyKey string, requestedDuration time.Duration) (IssuedCredential, error) {
	if !validIdentifier(organizationID) || !validIdentifier(projectID) || !validIdentifier(providerID) ||
		!validIdentifier(principalID) || !validIdentifier(requestID) || !validIdempotencyKey(idempotencyKey) {
		return IssuedCredential{}, ErrInvalidLease
	}
	expiresAt, err := LeaseExpiry(time.Now(), requestedDuration)
	if err != nil {
		return IssuedCredential{}, err
	}
	keyHash := sha256.Sum256([]byte(idempotencyKey))
	fingerprint := issueFingerprint(providerID, requestedDuration)
	leaseID, err := newID()
	if err != nil {
		return IssuedCredential{}, errors.New("generate dynamic credential lease ID")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return IssuedCredential{}, errors.New("begin dynamic credential lease")
	}
	defer rollback(tx)
	var existingID string
	err = tx.QueryRow(ctx, `INSERT INTO dynamic_secret_leases
		(lease_id,organization_id,project_id,provider_id,principal_id,status,idempotency_key_hash,
		request_fingerprint,expires_at,next_attempt_at)
		VALUES ($1,$2,$3,$4,$5,'provisioning',$6,$7,$8,now())
		ON CONFLICT (organization_id,project_id,principal_id,idempotency_key_hash) DO NOTHING
		RETURNING lease_id`, leaseID, organizationID, projectID, providerID, principalID,
		keyHash[:], fingerprint[:], expiresAt).Scan(&existingID)
	if errors.Is(err, pgx.ErrNoRows) {
		var priorFingerprint []byte
		var priorID string
		lookupErr := tx.QueryRow(ctx, `SELECT lease_id,request_fingerprint FROM dynamic_secret_leases
			WHERE organization_id=$1 AND project_id=$2 AND principal_id=$3 AND idempotency_key_hash=$4 FOR UPDATE`,
			organizationID, projectID, principalID, keyHash[:]).Scan(&priorID, &priorFingerprint)
		if lookupErr != nil {
			return IssuedCredential{}, errors.New("read dynamic credential idempotency state")
		}
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			return IssuedCredential{}, errors.New("finish dynamic credential idempotency lookup")
		}
		if !bytesEqual(priorFingerprint, fingerprint[:]) {
			if err := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
				Action: "dynamic.lease.issue.idempotency_conflict", ResourceType: "dynamic-credential-lease",
				ResourceID: priorID, Outcome: "denied", RequestID: requestID}); err != nil {
				return IssuedCredential{}, errors.New("persist dynamic credential idempotency audit event")
			}
			return IssuedCredential{}, ErrLeaseConflict
		}
		if err := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
			Action: "dynamic.lease.issue.replay", ResourceType: "dynamic-credential-lease",
			ResourceID: priorID, Outcome: "denied", RequestID: requestID}); err != nil {
			return IssuedCredential{}, errors.New("persist dynamic credential replay audit event")
		}
		return IssuedCredential{}, ErrIdempotencyReplay
	}
	if err != nil {
		return IssuedCredential{}, errors.New("reserve dynamic credential lease")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: "human", ActorID: principalID, Action: "dynamic.lease.issue.start",
		ResourceType: "dynamic-credential-lease", ResourceID: leaseID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return IssuedCredential{}, errors.New("persist dynamic credential issuance audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return IssuedCredential{}, errors.New("commit dynamic credential lease reservation")
	}
	provider, err := s.loadProvider(ctx, organizationID, projectID, providerID)
	if err != nil {
		_ = s.finishIssueFailure(ctx, leaseID, principalID, requestID, nil, "dynamic.lease.issue.failed", nil)
		return IssuedCredential{}, errors.New("load dynamic credential provider")
	}
	defer closeProvider(provider)
	password, err := GeneratePassword()
	if err != nil {
		_ = s.finishIssueFailure(ctx, leaseID, principalID, requestID, provider, "dynamic.lease.issue.failed", nil)
		return IssuedCredential{}, err
	}
	defer clear(password)
	if err := provider.Issue(ctx, IssueRequest{LeaseID: leaseID, Password: password, ExpiresAt: expiresAt}); err != nil {
		_ = s.finishIssueFailure(ctx, leaseID, principalID, requestID, provider, "dynamic.lease.issue.failed", nil)
		return IssuedCredential{}, errors.New("dynamic credential issuance failed")
	}
	metadata, err := s.finishIssueSuccess(ctx, leaseID, organizationID, projectID, providerID,
		principalID, requestID, expiresAt)
	if err != nil {
		_ = s.finishIssueFailure(ctx, leaseID, principalID, requestID, provider, "dynamic.lease.issue.failed", nil)
		return IssuedCredential{}, errors.New("persist dynamic credential issuance result")
	}
	return IssuedCredential{Lease: metadata, Target: provider.Target(), Username: "rg_" + leaseID,
		Password: append([]byte(nil), password...), ExpiresAt: expiresAt}, nil
}

func (s *Service) finishIssueSuccess(ctx context.Context, leaseID, organizationID, projectID, providerID,
	principalID, requestID string, expiresAt time.Time) (LeaseMetadata, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return LeaseMetadata{}, errors.New("begin dynamic credential lease completion")
	}
	defer rollback(tx)
	var lease LeaseMetadata
	err = tx.QueryRow(ctx, `UPDATE dynamic_secret_leases SET status='active',expires_at=$2,updated_at=now()
		WHERE lease_id=$1 AND status='provisioning'
		RETURNING lease_id,organization_id,project_id,provider_id,principal_id,status,expires_at,created_at,updated_at,revoked_at`,
		leaseID, expiresAt).Scan(&lease.ID, &lease.OrganizationID, &lease.ProjectID, &lease.ProviderID,
		&lease.PrincipalID, &lease.Status, &lease.ExpiresAt, &lease.CreatedAt, &lease.UpdatedAt, &lease.RevokedAt)
	if err != nil {
		return LeaseMetadata{}, errors.New("complete dynamic credential lease")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: "human", ActorID: principalID, Action: "dynamic.lease.issue.success",
		ResourceType: "dynamic-credential-lease", ResourceID: leaseID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return LeaseMetadata{}, errors.New("persist dynamic credential issuance audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return LeaseMetadata{}, errors.New("commit dynamic credential lease completion")
	}
	return lease, nil
}

func (s *Service) finishIssueFailure(ctx context.Context, leaseID, principalID, requestID string,
	provider Provider, action string, operationHash []byte) error {
	cleanupOK := false
	if provider != nil {
		cleanupOK = provider.Revoke(ctx, leaseID) == nil
	}
	status := "failed"
	if !cleanupOK {
		status = "revoke_pending"
	}
	ctxPersist, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctxPersist, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin dynamic credential failure persistence")
	}
	defer rollback(tx)
	var resourceOrganization string
	if err := tx.QueryRow(ctxPersist, `UPDATE dynamic_secret_leases SET status=$2,attempt_count=attempt_count+1,
		next_attempt_at=now()+interval '5 seconds',last_error_code='provider_operation_failed',updated_at=now()
		WHERE lease_id=$1 AND status IN ('provisioning','renewing','active','revoke_pending')
		RETURNING organization_id`, leaseID, status).Scan(&resourceOrganization); err != nil {
		return errors.New("persist dynamic credential failure state")
	}
	if err := s.audit.AppendInTransaction(ctxPersist, tx, audit.Event{Organization: resourceOrganization,
		ActorType: "human", ActorID: principalID, Action: action,
		ResourceType: "dynamic-credential-lease", ResourceID: leaseID,
		Outcome: "failure", RequestID: requestID}); err != nil {
		return errors.New("persist dynamic credential failure audit event")
	}
	if len(operationHash) != 0 {
		if _, err := tx.Exec(ctxPersist, `UPDATE dynamic_credential_operations SET status='failed',updated_at=now()
			WHERE lease_id=$1 AND idempotency_key_hash=$2 AND status='pending'`, leaseID, operationHash); err != nil {
			return errors.New("persist dynamic credential operation failure state")
		}
	}
	if err := tx.Commit(ctxPersist); err != nil {
		return errors.New("commit dynamic credential failure state")
	}
	return nil
}

func (s *Service) GetLease(ctx context.Context, organizationID, projectID, leaseID string) (LeaseMetadata, error) {
	var lease LeaseMetadata
	err := s.pool.QueryRow(ctx, `SELECT lease_id,organization_id,project_id,provider_id,principal_id,status,
		expires_at,created_at,updated_at,revoked_at FROM dynamic_secret_leases
		WHERE organization_id=$1 AND project_id=$2 AND lease_id=$3`, organizationID, projectID, leaseID).
		Scan(&lease.ID, &lease.OrganizationID, &lease.ProjectID, &lease.ProviderID, &lease.PrincipalID,
			&lease.Status, &lease.ExpiresAt, &lease.CreatedAt, &lease.UpdatedAt, &lease.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LeaseMetadata{}, ErrLeaseNotFound
	}
	if err != nil {
		return LeaseMetadata{}, errors.New("read dynamic credential lease")
	}
	return lease, nil
}

func (s *Service) RenewLease(ctx context.Context, organizationID, projectID, leaseID, principalID,
	requestID, idempotencyKey string, requestedDuration time.Duration) (IssuedCredential, error) {
	if !validIdentifier(organizationID) || !validIdentifier(projectID) || !validIdentifier(leaseID) ||
		!validIdentifier(principalID) || !validIdentifier(requestID) || !validIdempotencyKey(idempotencyKey) {
		return IssuedCredential{}, ErrInvalidLease
	}
	expiresAt, err := LeaseExpiry(time.Now(), requestedDuration)
	if err != nil {
		return IssuedCredential{}, err
	}
	keyHash := sha256.Sum256([]byte(idempotencyKey))
	fingerprint := sha256.Sum256([]byte(fmt.Sprintf("renew\x00%s\x00%d", leaseID, requestedDuration)))
	lease, err := s.reserveLeaseOperation(ctx, organizationID, projectID, leaseID, principalID,
		requestID, keyHash, fingerprint, "renew")
	if err != nil {
		if errors.Is(err, ErrIdempotencyReplay) {
			if auditErr := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
				Action: "dynamic.lease.renew.replay", ResourceType: "dynamic-credential-lease",
				ResourceID: leaseID, Outcome: "denied", RequestID: requestID}); auditErr != nil {
				return IssuedCredential{}, errors.New("persist dynamic credential renewal replay audit event")
			}
		}
		return IssuedCredential{}, err
	}
	provider, err := s.loadProvider(ctx, organizationID, projectID, lease.ProviderID)
	if err != nil {
		_ = s.finishRenewFailure(ctx, lease, requestID, nil)
		return IssuedCredential{}, errors.New("load dynamic credential provider")
	}
	defer closeProvider(provider)
	password, err := GeneratePassword()
	if err != nil {
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, err
	}
	defer clear(password)
	if err := provider.Renew(ctx, IssueRequest{LeaseID: leaseID, Password: password, ExpiresAt: expiresAt}); err != nil {
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("dynamic credential renewal failed")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("begin dynamic credential renewal completion")
	}
	defer rollback(tx)
	var updated LeaseMetadata
	err = tx.QueryRow(ctx, `UPDATE dynamic_secret_leases SET status='active',expires_at=$2,updated_at=now()
		WHERE lease_id=$1 AND status='renewing'
		RETURNING lease_id,organization_id,project_id,provider_id,principal_id,status,expires_at,created_at,updated_at,revoked_at`,
		leaseID, expiresAt).Scan(&updated.ID, &updated.OrganizationID, &updated.ProjectID, &updated.ProviderID,
		&updated.PrincipalID, &updated.Status, &updated.ExpiresAt, &updated.CreatedAt, &updated.UpdatedAt, &updated.RevokedAt)
	if err != nil {
		rollback(tx)
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("complete dynamic credential renewal")
	}
	if _, err := tx.Exec(ctx, `UPDATE dynamic_credential_operations SET status='completed',updated_at=now()
		WHERE lease_id=$1 AND idempotency_key_hash=$2 AND status='pending'`, leaseID, keyHash[:]); err != nil {
		rollback(tx)
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("complete dynamic credential renewal idempotency record")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: "human", ActorID: principalID, Action: "dynamic.lease.renew.success",
		ResourceType: "dynamic-credential-lease", ResourceID: leaseID,
		Outcome: "success", RequestID: requestID}); err != nil {
		rollback(tx)
		_ = s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("persist dynamic credential renewal audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		s.finishRenewFailure(ctx, lease, requestID, provider)
		return IssuedCredential{}, errors.New("commit dynamic credential renewal")
	}
	return IssuedCredential{Lease: updated, Target: provider.Target(), Username: "rg_" + leaseID,
		Password: append([]byte(nil), password...), ExpiresAt: expiresAt}, nil
}

func (s *Service) RevokeLease(ctx context.Context, organizationID, projectID, leaseID, principalID,
	requestID, idempotencyKey string) (LeaseMetadata, error) {
	if !validIdentifier(organizationID) || !validIdentifier(projectID) || !validIdentifier(leaseID) ||
		!validIdentifier(principalID) || !validIdentifier(requestID) || !validIdempotencyKey(idempotencyKey) {
		return LeaseMetadata{}, ErrInvalidLease
	}
	keyHash := sha256.Sum256([]byte(idempotencyKey))
	fingerprint := sha256.Sum256([]byte("revoke\x00" + leaseID))
	if prior, found, replayErr := s.completedRevocationReplay(ctx, organizationID, projectID, leaseID,
		principalID, requestID, keyHash, fingerprint); found || replayErr != nil {
		return prior, replayErr
	}
	lease, err := s.reserveLeaseOperation(ctx, organizationID, projectID, leaseID, principalID,
		requestID, keyHash, fingerprint, "revoke")
	if err != nil {
		if errors.Is(err, ErrIdempotencyReplay) {
			if auditErr := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
				Action: "dynamic.lease.revoke.replay", ResourceType: "dynamic-credential-lease",
				ResourceID: leaseID, Outcome: "denied", RequestID: requestID}); auditErr != nil {
				return LeaseMetadata{}, errors.New("persist dynamic credential revoke replay audit event")
			}
		}
		return LeaseMetadata{}, err
	}
	provider, err := s.loadProvider(ctx, organizationID, projectID, lease.ProviderID)
	if err != nil {
		if retryErr := s.finishRevocationFailure(ctx, lease, "", "human", principalID, "dynamic.lease.revoke.retry", requestID); retryErr != nil {
			return LeaseMetadata{}, retryErr
		}
		return LeaseMetadata{}, errors.New("dynamic credential revocation is pending retry")
	}
	defer closeProvider(provider)
	if err := provider.Revoke(ctx, leaseID); err != nil {
		if retryErr := s.finishRevocationFailure(ctx, lease, "", "human", principalID, "dynamic.lease.revoke.retry", requestID); retryErr != nil {
			return LeaseMetadata{}, retryErr
		}
		return LeaseMetadata{}, errors.New("dynamic credential revocation is pending retry")
	}
	metadata, err := s.finishRevocationSuccessForActor(ctx, lease, "human", principalID,
		"dynamic.lease.revoke.success", requestID, keyHash[:])
	return metadata, err
}

func (s *Service) completedRevocationReplay(ctx context.Context, organizationID, projectID, leaseID, principalID,
	requestID string, keyHash, fingerprint [32]byte) (LeaseMetadata, bool, error) {
	var operation, status string
	var priorFingerprint []byte
	err := s.pool.QueryRow(ctx, `SELECT operation,status,request_fingerprint FROM dynamic_credential_operations
		WHERE lease_id=$1 AND idempotency_key_hash=$2`, leaseID, keyHash[:]).Scan(
		&operation, &status, &priorFingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return LeaseMetadata{}, false, nil
	}
	if err != nil {
		return LeaseMetadata{}, true, errors.New("read dynamic credential revoke replay state")
	}
	if operation != "revoke" || !bytesEqual(priorFingerprint, fingerprint[:]) {
		return LeaseMetadata{}, true, ErrLeaseConflict
	}
	lease, err := s.GetLease(ctx, organizationID, projectID, leaseID)
	if err != nil {
		return LeaseMetadata{}, true, err
	}
	if status != "completed" {
		if auditErr := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
			Action: "dynamic.lease.revoke.replay", ResourceType: "dynamic-credential-lease",
			ResourceID: leaseID, Outcome: "denied", RequestID: requestID}); auditErr != nil {
			return LeaseMetadata{}, true, errors.New("persist dynamic credential revoke replay audit event")
		}
		return LeaseMetadata{}, true, ErrIdempotencyReplay
	}
	if err := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: principalID,
		Action: "dynamic.lease.revoke.replay", ResourceType: "dynamic-credential-lease",
		ResourceID: leaseID, Outcome: "denied", RequestID: requestID}); err != nil {
		return LeaseMetadata{}, true, errors.New("persist dynamic credential revoke replay audit event")
	}
	return lease, true, nil
}

func (s *Service) reserveLeaseOperation(ctx context.Context, organizationID, projectID, leaseID, principalID,
	requestID string, keyHash, fingerprint [32]byte, operation string) (leaseOperation, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return leaseOperation{}, errors.New("begin dynamic credential operation")
	}
	defer rollback(tx)
	var lease leaseOperation
	err = tx.QueryRow(ctx, `SELECT lease_id,organization_id,project_id,provider_id,principal_id,status,expires_at,
		created_at,updated_at,revoked_at FROM dynamic_secret_leases
		WHERE organization_id=$1 AND project_id=$2 AND lease_id=$3 FOR UPDATE`,
		organizationID, projectID, leaseID).Scan(&lease.ID, &lease.OrganizationID, &lease.ProjectID,
		&lease.ProviderID, &lease.PrincipalID, &lease.Status, &lease.ExpiresAt,
		&lease.CreatedAt, &lease.UpdatedAt, &lease.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return leaseOperation{}, ErrLeaseNotFound
	}
	if err != nil {
		return leaseOperation{}, errors.New("read dynamic credential lease")
	}
	if lease.Status != "active" || !lease.ExpiresAt.After(time.Now()) {
		return leaseOperation{}, ErrLeaseConflict
	}
	insertResult, err := tx.Exec(ctx, `INSERT INTO dynamic_credential_operations
		(lease_id,idempotency_key_hash,operation,request_fingerprint,status)
		VALUES ($1,$2,$3,$4,'pending') ON CONFLICT (lease_id,idempotency_key_hash) DO NOTHING`,
		leaseID, keyHash[:], operation, fingerprint[:])
	if err != nil {
		return leaseOperation{}, errors.New("reserve dynamic credential operation idempotency key")
	}
	var storedOperation, storedStatus string
	var storedFingerprint []byte
	if err := tx.QueryRow(ctx, `SELECT operation,request_fingerprint,status FROM dynamic_credential_operations
		WHERE lease_id=$1 AND idempotency_key_hash=$2`, leaseID, keyHash[:]).Scan(
		&storedOperation, &storedFingerprint, &storedStatus); err != nil {
		return leaseOperation{}, errors.New("read dynamic credential operation idempotency state")
	}
	if storedOperation != operation || !bytesEqual(storedFingerprint, fingerprint[:]) {
		return leaseOperation{}, ErrLeaseConflict
	}
	if insertResult.RowsAffected() == 0 || storedStatus != "pending" {
		return leaseOperation{}, ErrIdempotencyReplay
	}
	if storedStatus == "pending" {
		var operationCount int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM dynamic_credential_operations
			WHERE lease_id=$1 AND status='pending' AND idempotency_key_hash<>$2`, leaseID, keyHash[:]).Scan(&operationCount); err != nil {
			return leaseOperation{}, errors.New("check dynamic credential operation state")
		}
		if operationCount > 0 {
			return leaseOperation{}, ErrLeaseConflict
		}
	}
	lease.IdempotencyHash, lease.Fingerprint = keyHash, fingerprint
	lease.ActorID = principalID
	if operation == "renew" {
		if _, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET status='renewing',updated_at=now()
			WHERE lease_id=$1 AND status='active'`, leaseID); err != nil {
			return leaseOperation{}, errors.New("reserve dynamic credential renewal")
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET status='revoke_pending',next_attempt_at=now(),updated_at=now()
			WHERE lease_id=$1 AND status='active'`, leaseID); err != nil {
			return leaseOperation{}, errors.New("reserve dynamic credential revocation")
		}
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: "human", ActorID: principalID, Action: "dynamic.lease." + operation + ".start",
		ResourceType: "dynamic-credential-lease", ResourceID: leaseID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return leaseOperation{}, errors.New("persist dynamic credential operation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return leaseOperation{}, errors.New("commit dynamic credential operation reservation")
	}
	return lease, nil
}

func (s *Service) finishRenewFailure(ctx context.Context, lease leaseOperation, requestID string, provider Provider) error {
	if err := s.finishIssueFailure(ctx, lease.ID, lease.ActorID, requestID, provider,
		"dynamic.lease.renew.failed", lease.IdempotencyHash[:]); err != nil {
		return err
	}
	return nil
}

func (s *Service) finishRevocationSuccessForActor(ctx context.Context, lease leaseOperation, actorType, actorID,
	action, requestID string, idempotencyHash []byte) (LeaseMetadata, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return LeaseMetadata{}, errors.New("begin dynamic credential revocation completion")
	}
	defer rollback(tx)
	status := "revoked"
	if lease.ExpiresAt.Before(time.Now()) {
		status = "expired"
	}
	var result LeaseMetadata
	err = tx.QueryRow(ctx, `UPDATE dynamic_secret_leases SET status=$2,revoked_at=now(),updated_at=now(),
		worker_token=NULL,worker_lease_until=NULL,last_error_code=NULL
		WHERE lease_id=$1 AND status='revoke_pending'
		RETURNING lease_id,organization_id,project_id,provider_id,principal_id,status,expires_at,created_at,updated_at,revoked_at`,
		lease.ID, status).Scan(&result.ID, &result.OrganizationID, &result.ProjectID, &result.ProviderID,
		&result.PrincipalID, &result.Status, &result.ExpiresAt, &result.CreatedAt, &result.UpdatedAt, &result.RevokedAt)
	if err != nil {
		return LeaseMetadata{}, errors.New("finish dynamic credential revocation")
	}
	if len(idempotencyHash) != 0 {
		if _, err := tx.Exec(ctx, `UPDATE dynamic_credential_operations SET status='completed',updated_at=now()
			WHERE lease_id=$1 AND idempotency_key_hash=$2 AND status='pending'`, lease.ID, idempotencyHash); err != nil {
			return LeaseMetadata{}, errors.New("complete dynamic credential operation idempotency record")
		}
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: lease.OrganizationID,
		ActorType: actorType, ActorID: actorID, Action: action,
		ResourceType: "dynamic-credential-lease", ResourceID: lease.ID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return LeaseMetadata{}, errors.New("persist dynamic credential revocation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return LeaseMetadata{}, errors.New("commit dynamic credential revocation")
	}
	return result, nil
}

func (s *Service) ProcessDueLeaseRevocation(ctx context.Context) (bool, error) {
	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return false, errors.New("generate dynamic credential worker lease")
	}
	token := hex.EncodeToString(tokenBytes[:])
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("begin dynamic credential expiry poll")
	}
	defer rollback(tx)
	var operation leaseOperation
	err = tx.QueryRow(ctx, `SELECT lease_id,organization_id,project_id,provider_id,principal_id,status,expires_at,
		created_at,updated_at,revoked_at FROM dynamic_secret_leases
		WHERE ((status='active' AND expires_at<=now()) OR
		(status='revoke_pending' AND next_attempt_at<=now()) OR
		(status IN ('provisioning','renewing') AND updated_at<now()-interval '5 minutes'))
		AND (worker_lease_until IS NULL OR worker_lease_until<=now())
		ORDER BY LEAST(expires_at,next_attempt_at),lease_id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(
		&operation.ID, &operation.OrganizationID, &operation.ProjectID, &operation.ProviderID,
		&operation.PrincipalID, &operation.OriginalStatus, &operation.ExpiresAt, &operation.CreatedAt,
		&operation.UpdatedAt, &operation.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return false, errors.New("finish empty dynamic credential expiry poll")
		}
		return false, nil
	}
	if err != nil {
		return false, errors.New("claim expired dynamic credential lease")
	}
	if _, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET status='revoke_pending',worker_token=$2,
		worker_lease_until=now()+interval '1 minute',updated_at=now() WHERE lease_id=$1`, operation.ID, token); err != nil {
		return false, errors.New("claim expired dynamic credential lease")
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errors.New("commit dynamic credential worker claim")
	}
	provider, err := s.loadProvider(ctx, operation.OrganizationID, operation.ProjectID, operation.ProviderID)
	if err == nil {
		defer closeProvider(provider)
		err = provider.Revoke(ctx, operation.ID)
	}
	if err != nil {
		return true, s.finishRevocationFailure(ctx, operation, token, "system", "rivergate-worker",
			"dynamic.lease.revoke.retry", "dynamic-lease-worker")
	}
	return true, s.finishRevocationSuccess(ctx, operation, token, "rivergate-worker", "dynamic.lease.expire")
}

func (s *Service) finishRevocationSuccess(ctx context.Context, lease leaseOperation, token, actorID, action string) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin dynamic credential revocation completion")
	}
	defer rollback(tx)
	status := "revoked"
	if lease.ExpiresAt.Before(time.Now()) {
		status = "expired"
	}
	resultRows, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET status=$2,revoked_at=now(),updated_at=now(),
		worker_token=NULL,worker_lease_until=NULL,last_error_code=NULL
		WHERE lease_id=$1 AND worker_token=$3`, lease.ID, status, token)
	if err != nil {
		return errors.New("finish dynamic credential revocation")
	}
	if resultRows.RowsAffected() != 1 {
		return errors.New("dynamic credential worker lease was superseded")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: lease.OrganizationID,
		ActorType: "system", ActorID: actorID, Action: action, ResourceType: "dynamic-credential-lease",
		ResourceID: lease.ID, Outcome: "success", RequestID: "dynamic-lease-worker"}); err != nil {
		return errors.New("persist dynamic credential revocation audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit dynamic credential revocation")
	}
	return nil
}

func (s *Service) finishRevocationFailure(ctx context.Context, lease leaseOperation, token, actorType, actorID, action, requestID string) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin dynamic credential retry update")
	}
	defer rollback(tx)
	resultRows, err := tx.Exec(ctx, `UPDATE dynamic_secret_leases SET attempt_count=attempt_count+1,
		next_attempt_at=now()+make_interval(secs => LEAST(3600, power(2, LEAST(attempt_count,11))::integer)),
		worker_token=NULL,worker_lease_until=NULL,last_error_code='provider_revoke_failed',updated_at=now()
		WHERE lease_id=$1 AND (($2='' AND worker_token IS NULL) OR worker_token=$2)`, lease.ID, token)
	if err != nil {
		return errors.New("schedule dynamic credential revocation retry")
	}
	if resultRows.RowsAffected() != 1 {
		return errors.New("dynamic credential revocation state changed during retry scheduling")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: lease.OrganizationID,
		ActorType: actorType, ActorID: actorID, Action: action,
		ResourceType: "dynamic-credential-lease", ResourceID: lease.ID,
		Outcome: "failure", RequestID: requestID}); err != nil {
		return errors.New("persist dynamic credential retry audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit dynamic credential retry state")
	}
	return nil
}

func (s *Service) RunLeaseExpiryWorker(ctx context.Context, interval time.Duration, onError func(error), onResult ...func(time.Duration, bool, error)) error {
	if interval <= 0 {
		return errors.New("dynamic credential worker interval must be positive")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for batch := 0; batch < 10; batch++ {
			started := time.Now()
			worked, err := s.ProcessDueLeaseRevocation(ctx)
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

func issueFingerprint(providerID string, duration time.Duration) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("issue\x00%s\x00%d", providerID, duration)))
}

func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func newID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var difference byte
	for i := range a {
		difference |= a[i] ^ b[i]
	}
	return difference == 0
}
