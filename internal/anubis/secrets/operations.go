package secrets

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

type KeyMetadata struct {
	ID               string    `json:"id"`
	OrganizationID   string    `json:"organization_id"`
	ProjectID        string    `json:"project_id,omitempty"`
	Type             string    `json:"type"`
	Version          uint32    `json:"version"`
	Status           string    `json:"status"`
	ParentKeyID      string    `json:"parent_key_id"`
	ParentKeyVersion uint32    `json:"parent_key_version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type AuditEntry struct {
	ID           string    `json:"id"`
	Sequence     int64     `json:"sequence"`
	ActorType    string    `json:"actor_type"`
	ActorID      string    `json:"actor_id"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id"`
	Outcome      string    `json:"outcome"`
	RequestID    string    `json:"request_id"`
	OccurredAt   time.Time `json:"occurred_at"`
	EventHash    string    `json:"event_hash"`
}

func (s *Service) ListKeyMetadata(ctx context.Context, principalID, organizationID string) ([]KeyMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Organization, organizationID,
		authorization.ManageKeys, "key.metadata.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT key_id, organization_id, COALESCE(project_id,''), key_type,
		key_version, status, parent_key_id, parent_key_version, created_at, updated_at
		FROM key_records WHERE organization_id=$1 ORDER BY project_id NULLS FIRST, key_type, key_version DESC`, organizationID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]KeyMetadata, 0)
	for rows.Next() {
		var item KeyMetadata
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Type, &item.Version,
			&item.Status, &item.ParentKeyID, &item.ParentKeyVersion, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, organizationID, principalID, "key.metadata.list", "organization-keys", organizationID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) ListAuditEvents(ctx context.Context, principalID, organizationID string, before int64, limit int) ([]AuditEntry, int64, error) {
	if before < 0 {
		return nil, 0, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, organizationID, authorization.Organization, organizationID,
		authorization.ReadAudit, "audit.events.list"); err != nil {
		return nil, 0, err
	}
	limit = normalizeLimit(limit)
	rows, err := s.pool.Query(ctx, `SELECT event_id, sequence, actor_type, actor_id, action,
		resource_type, resource_id, outcome, request_id, occurred_at, encode(event_hash,'hex')
		FROM audit_events WHERE organization_id=$1 AND ($2=0 OR sequence<$2)
		ORDER BY sequence DESC LIMIT $3`, organizationID, before, limit+1)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	items := make([]AuditEntry, 0, limit+1)
	for rows.Next() {
		var item AuditEntry
		if err := rows.Scan(&item.ID, &item.Sequence, &item.ActorType, &item.ActorID, &item.Action,
			&item.ResourceType, &item.ResourceID, &item.Outcome, &item.RequestID, &item.OccurredAt, &item.EventHash); err != nil {
			rows.Close()
			return nil, 0, ErrUnavailable
		}
		items = append(items, item)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return nil, 0, ErrUnavailable
	}
	nextBefore := int64(0)
	if len(items) > limit {
		items = items[:limit]
		nextBefore = items[len(items)-1].Sequence
	}
	// Audit-log access is itself recorded in the system chain to avoid changing
	// the tenant chain while the caller pages through that tenant's events.
	if err := s.audit.Append(ctx, audit.Event{
		Organization: identity.SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "audit.events.read", ResourceType: "organization-audit", ResourceID: organizationID,
		Outcome: "success", RequestID: requestIDFromContext(ctx),
	}); err != nil {
		return nil, 0, errors.Join(ErrUnavailable, err)
	}
	return items, nextBefore, nil
}

func (s *Service) StartProjectKeyRotation(ctx context.Context, principalID, organizationID, projectID string) (keymanagement.RotationJob, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.ManageKeys, "key.project.rotate.start"); err != nil {
		return keymanagement.RotationJob{}, err
	}
	job, err := s.keys.StartProjectKeyRotation(ctx, organizationID, projectID, keymanagement.Actor{
		Type: "human", ID: principalID, RequestID: requestIDFromContext(ctx),
	})
	if err != nil {
		return keymanagement.RotationJob{}, ErrUnavailable
	}
	return job, nil
}

func (s *Service) StartOrganizationKeyRotation(ctx context.Context, principalID, organizationID string) (keymanagement.HierarchyRotationJob, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Organization, organizationID,
		authorization.ManageKeys, "key.organization.rotate.start"); err != nil {
		return keymanagement.HierarchyRotationJob{}, err
	}
	job, err := s.keys.StartOrganizationKEKRotation(ctx, organizationID, keymanagement.Actor{
		Type: "human", ID: principalID, RequestID: requestIDFromContext(ctx),
	})
	if err != nil {
		return keymanagement.HierarchyRotationJob{}, ErrUnavailable
	}
	return job, nil
}

func (s *Service) GetOrganizationKeyRotation(ctx context.Context, principalID, organizationID, jobID string) (keymanagement.HierarchyRotationJob, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Organization, organizationID,
		authorization.ManageKeys, "key.organization.rotate.status"); err != nil {
		return keymanagement.HierarchyRotationJob{}, err
	}
	job, err := s.keys.GetHierarchyRotation(ctx, "organization", organizationID, jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return keymanagement.HierarchyRotationJob{}, ErrNotFound
	}
	if err != nil {
		return keymanagement.HierarchyRotationJob{}, ErrUnavailable
	}
	if err := s.record(ctx, organizationID, principalID, "key.organization.rotate.status", "key-hierarchy-rotation", job.ID, "success"); err != nil {
		return keymanagement.HierarchyRotationJob{}, err
	}
	return job, nil
}

func (s *Service) GetProjectKeyRotation(ctx context.Context, principalID, organizationID, projectID, jobID string) (keymanagement.RotationJob, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.ManageKeys, "key.project.rotate.status"); err != nil {
		return keymanagement.RotationJob{}, err
	}
	job, err := s.keys.GetProjectKeyRotation(ctx, organizationID, projectID, jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return keymanagement.RotationJob{}, ErrNotFound
	}
	if err != nil {
		return keymanagement.RotationJob{}, ErrUnavailable
	}
	if err := s.record(ctx, organizationID, principalID, "key.project.rotate.status", "project-key-rotation", job.ID, "success"); err != nil {
		return keymanagement.RotationJob{}, err
	}
	return job, nil
}
