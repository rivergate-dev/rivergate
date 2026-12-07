package secrets

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

type SecretRotationPolicy struct {
	OrganizationID  string    `json:"organization_id"`
	ProjectID       string    `json:"project_id"`
	EnvironmentID   string    `json:"environment_id"`
	SecretID        string    `json:"secret_id"`
	IntervalSeconds int       `json:"interval_seconds"`
	NextRotationAt  time.Time `json:"next_rotation_at"`
	Enabled         bool      `json:"enabled"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type SecretRotationRequest struct {
	ID                     string     `json:"id"`
	SecretID               string     `json:"secret_id"`
	DueAt                  time.Time  `json:"due_at"`
	Status                 string     `json:"status"`
	CompletedVersionNumber *int       `json:"completed_version_number,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	CompletedAt            *time.Time `json:"completed_at,omitempty"`
}

func (s *Service) SetSecretRotationPolicy(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string,
	intervalSeconds int) (SecretRotationPolicy, error) {
	if intervalSeconds < 3600 || intervalSeconds > 31536000 {
		return SecretRotationPolicy{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID,
		authorization.WriteSecret, "secret.rotation_policy.set"); err != nil {
		return SecretRotationPolicy{}, err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return SecretRotationPolicy{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var active bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM secrets WHERE organization_id=$1 AND project_id=$2
		AND environment_id=$3 AND secret_id=$4 AND status='active')`, orgID, projectID, environmentID, secretID).Scan(&active); err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	if !active {
		return SecretRotationPolicy{}, ErrNotFound
	}
	var policy SecretRotationPolicy
	err = tx.QueryRow(ctx, `INSERT INTO secret_rotation_policies
		(organization_id,project_id,environment_id,secret_id,interval_seconds,next_rotation_at,enabled,created_by)
		VALUES($1,$2,$3,$4,$5,now()+make_interval(secs => $5::double precision),TRUE,$6)
		ON CONFLICT(organization_id,project_id,environment_id,secret_id) DO UPDATE SET
		interval_seconds=EXCLUDED.interval_seconds,next_rotation_at=now()+make_interval(secs => EXCLUDED.interval_seconds::double precision),
		enabled=TRUE,updated_at=now()
		RETURNING organization_id,project_id,environment_id,secret_id,interval_seconds,next_rotation_at,enabled,updated_at`,
		orgID, projectID, environmentID, secretID, intervalSeconds, principalID).Scan(&policy.OrganizationID,
		&policy.ProjectID, &policy.EnvironmentID, &policy.SecretID, &policy.IntervalSeconds,
		&policy.NextRotationAt, &policy.Enabled, &policy.UpdatedAt)
	if err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: orgID, ActorType: "human", ActorID: principalID,
		Action: "secret.rotation_policy.set", ResourceType: "secret", ResourceID: secretID,
		Outcome: "success", RequestID: requestIDFromContext(ctx)}); err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	return policy, nil
}

func (s *Service) GetSecretRotationPolicy(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string) (SecretRotationPolicy, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID,
		authorization.ReadMetadata, "secret.rotation_policy.read"); err != nil {
		return SecretRotationPolicy{}, err
	}
	var policy SecretRotationPolicy
	err := s.pool.QueryRow(ctx, `SELECT organization_id,project_id,environment_id,secret_id,interval_seconds,
		next_rotation_at,enabled,updated_at FROM secret_rotation_policies WHERE organization_id=$1 AND project_id=$2
		AND environment_id=$3 AND secret_id=$4`, orgID, projectID, environmentID, secretID).Scan(
		&policy.OrganizationID, &policy.ProjectID, &policy.EnvironmentID, &policy.SecretID,
		&policy.IntervalSeconds, &policy.NextRotationAt, &policy.Enabled, &policy.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecretRotationPolicy{}, ErrNotFound
	}
	if err != nil {
		return SecretRotationPolicy{}, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "secret.rotation_policy.read", "secret", secretID, "success"); err != nil {
		return SecretRotationPolicy{}, err
	}
	return policy, nil
}

func (s *Service) DeleteSecretRotationPolicy(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string) error {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID,
		authorization.WriteSecret, "secret.rotation_policy.delete"); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	command, err := tx.Exec(ctx, `DELETE FROM secret_rotation_policies WHERE organization_id=$1 AND project_id=$2
		AND environment_id=$3 AND secret_id=$4`, orgID, projectID, environmentID, secretID)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE secret_rotation_requests SET status='cancelled'
		WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4 AND status='pending'`,
		orgID, projectID, environmentID, secretID); err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: orgID, ActorType: "human", ActorID: principalID,
		Action: "secret.rotation_policy.delete", ResourceType: "secret", ResourceID: secretID,
		Outcome: "success", RequestID: requestIDFromContext(ctx)}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) ListSecretRotationRequests(ctx context.Context, principalID, orgID, projectID, environmentID, secretID string) ([]SecretRotationRequest, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID,
		authorization.ReadMetadata, "secret.rotation_requests.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT rotation_request_id,secret_id,due_at,status,completed_version_number,
		created_at,completed_at FROM secret_rotation_requests WHERE organization_id=$1 AND project_id=$2
		AND environment_id=$3 AND secret_id=$4 ORDER BY created_at DESC LIMIT 100`, orgID, projectID, environmentID, secretID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]SecretRotationRequest, 0)
	for rows.Next() {
		var item SecretRotationRequest
		if err := rows.Scan(&item.ID, &item.SecretID, &item.DueAt, &item.Status,
			&item.CompletedVersionNumber, &item.CreatedAt, &item.CompletedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "secret.rotation_requests.list", "secret", secretID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

// ProcessDueSecretRotations creates bounded, durable replacement requests. It
// never generates or logs secret values or changes external credentials.
func ProcessDueSecretRotations(ctx context.Context, pool interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}, auditStore *audit.PostgresStore) (bool, error) {
	if pool == nil || auditStore == nil {
		return false, errors.New("database and audit store are required")
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("begin scheduled secret rotation pass")
	}
	defer tx.Rollback(context.Background())
	type duePolicy struct {
		orgID, projectID, environmentID, secretID string
		intervalSeconds                           int
		dueAt                                     time.Time
	}
	rows, err := tx.Query(ctx, `SELECT p.organization_id,p.project_id,p.environment_id,p.secret_id,p.interval_seconds,p.next_rotation_at
		FROM secret_rotation_policies p WHERE p.enabled=TRUE AND p.next_rotation_at<=now()
		AND NOT EXISTS(SELECT 1 FROM secret_rotation_requests r WHERE r.organization_id=p.organization_id
		AND r.project_id=p.project_id AND r.environment_id=p.environment_id AND r.secret_id=p.secret_id AND r.status='pending')
		ORDER BY p.next_rotation_at LIMIT 50 FOR UPDATE OF p SKIP LOCKED`)
	if err != nil {
		return false, errors.New("select due secret rotation policies")
	}
	var policies []duePolicy
	for rows.Next() {
		var policy duePolicy
		if err := rows.Scan(&policy.orgID, &policy.projectID, &policy.environmentID, &policy.secretID,
			&policy.intervalSeconds, &policy.dueAt); err != nil {
			rows.Close()
			return false, errors.New("read due secret rotation policy")
		}
		policies = append(policies, policy)
	}
	rows.Close()
	if rows.Err() != nil {
		return false, errors.New("read due secret rotation policies")
	}
	for _, policy := range policies {
		requestID, err := randomID()
		if err != nil {
			return false, errors.New("generate secret rotation request ID")
		}
		_, err = tx.Exec(ctx, `INSERT INTO secret_rotation_requests(rotation_request_id,organization_id,project_id,
			environment_id,secret_id,due_at,status) VALUES($1,$2,$3,$4,$5,$6,'pending')`,
			requestID, policy.orgID, policy.projectID, policy.environmentID, policy.secretID, policy.dueAt)
		if err != nil {
			return false, errors.New("persist scheduled secret rotation request")
		}
		if _, err := tx.Exec(ctx, `UPDATE secret_rotation_policies SET next_rotation_at=now()+make_interval(secs => $5::double precision),
			updated_at=now() WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4`,
			policy.orgID, policy.projectID, policy.environmentID, policy.secretID, policy.intervalSeconds); err != nil {
			return false, errors.New("advance scheduled secret rotation")
		}
		if err := auditStore.AppendInTransaction(ctx, tx, audit.Event{Organization: policy.orgID,
			ActorType: "secret-rotation-worker", ActorID: "rivergate-worker", Action: "secret.rotation.due",
			ResourceType: "secret-rotation-request", ResourceID: requestID, Outcome: "success",
			RequestID: "secret-rotation-" + requestID}); err != nil {
			return false, errors.New("audit scheduled secret rotation request")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errors.New("commit scheduled secret rotation requests")
	}
	return len(policies) > 0, nil
}

func RunSecretRotationScheduler(ctx context.Context, pool interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}, auditStore *audit.PostgresStore, interval time.Duration, onError func(error), onResult ...func(time.Duration, bool, error)) error {
	if interval <= 0 {
		return errors.New("secret rotation scheduler interval must be positive")
	}
	for {
		started := time.Now()
		worked, err := ProcessDueSecretRotations(ctx, pool, auditStore)
		if len(onResult) > 0 && onResult[0] != nil {
			onResult[0](time.Since(started), worked, err)
		}
		if err != nil && onError != nil {
			onError(err)
		}
		if worked && err == nil {
			continue
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
