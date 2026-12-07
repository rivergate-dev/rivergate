package secrets

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

func (s *Service) ListProjects(ctx context.Context, principalID, orgID string) ([]Project, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ReadMetadata, "project.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT project_id, organization_id, slug, display_name, description, created_at
		FROM projects WHERE organization_id = $1 AND status = 'active' ORDER BY slug, project_id`, orgID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]Project, 0)
	for rows.Next() {
		var item Project
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.Slug, &item.DisplayName, &item.Description, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "project.list", "organization", orgID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) GetProject(ctx context.Context, principalID, orgID, projectID string) (Project, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Project, projectID, authorization.ReadMetadata, "project.read"); err != nil {
		return Project{}, err
	}
	var item Project
	err := s.pool.QueryRow(ctx, `SELECT project_id, organization_id, slug, display_name, description, created_at
		FROM projects WHERE organization_id = $1 AND project_id = $2 AND status = 'active'`, orgID, projectID).
		Scan(&item.ID, &item.OrganizationID, &item.Slug, &item.DisplayName, &item.Description, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "project.read", "project", projectID, "success"); err != nil {
		return Project{}, err
	}
	return item, nil
}

func (s *Service) CreateProject(ctx context.Context, principalID, orgID, slug, displayName, description, requestID string) (Project, error) {
	if !validComponent(slug) || strings.TrimSpace(displayName) == "" || len(displayName) > 255 || len(description) > 2048 {
		return Project{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManageOrg, "project.create"); err != nil {
		return Project{}, err
	}
	projectID, err := randomID()
	if err != nil {
		return Project{}, ErrUnavailable
	}
	actor := keymanagement.Actor{Type: "human", ID: principalID, RequestID: requestID}
	if err := s.ensureOrganizationKey(ctx, orgID, actor); err != nil {
		return Project{}, ErrUnavailable
	}
	var existing Project
	lookupErr := s.pool.QueryRow(ctx, `SELECT project_id, organization_id, slug, display_name, description, created_at
		FROM projects WHERE organization_id = $1 AND slug = $2 AND status = 'active'`, orgID, slug).
		Scan(&existing.ID, &existing.OrganizationID, &existing.Slug, &existing.DisplayName, &existing.Description, &existing.CreatedAt)
	if lookupErr == nil {
		if existing.DisplayName != strings.TrimSpace(displayName) || existing.Description != strings.TrimSpace(description) {
			return Project{}, ErrConflict
		}
		if err := s.ensureProjectKey(ctx, orgID, existing.ID, actor); err != nil {
			return Project{}, ErrUnavailable
		}
		return existing, nil
	}
	if !errors.Is(lookupErr, pgx.ErrNoRows) {
		return Project{}, ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Project{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(ctx, `INSERT INTO projects (organization_id, project_id, slug, display_name, description)
		SELECT $1,$2,$3,$4,$5 WHERE EXISTS (SELECT 1 FROM organizations WHERE organization_id = $1 AND status = 'active')`,
		orgID, projectID, slug, strings.TrimSpace(displayName), strings.TrimSpace(description))
	if err != nil {
		return Project{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "project.create",
		ResourceType: "project", ResourceID: projectID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Project{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Project{}, ErrUnavailable
	}
	if err := s.ensureProjectKey(ctx, orgID, projectID, actor); err != nil {
		return Project{}, ErrUnavailable
	}
	return Project{ID: projectID, OrganizationID: orgID, Slug: slug, DisplayName: strings.TrimSpace(displayName), Description: strings.TrimSpace(description), CreatedAt: time.Now().UTC()}, nil
}

func (s *Service) UpdateProject(ctx context.Context, principalID, orgID, projectID, displayName, description, requestID string) (Project, error) {
	if strings.TrimSpace(displayName) == "" || len(displayName) > 255 || len(description) > 2048 {
		return Project{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Project, projectID, authorization.ManageOrg, "project.update"); err != nil {
		return Project{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Project{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var item Project
	err = tx.QueryRow(ctx, `UPDATE projects SET display_name = $3, description = $4, updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND status = 'active'
		RETURNING project_id, organization_id, slug, display_name, description, created_at`,
		orgID, projectID, strings.TrimSpace(displayName), strings.TrimSpace(description)).Scan(
		&item.ID, &item.OrganizationID, &item.Slug, &item.DisplayName, &item.Description, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "project.update",
		ResourceType: "project", ResourceID: projectID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Project{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Project{}, ErrUnavailable
	}
	return item, nil
}

func (s *Service) DeleteProject(ctx context.Context, principalID, orgID, projectID, requestID string) error {
	if err := s.authorize(ctx, principalID, orgID, authorization.Project, projectID, authorization.ManageOrg, "project.delete"); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	command, err := tx.Exec(ctx, `UPDATE projects SET status = 'deleted', updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND status = 'active'`, orgID, projectID)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return ErrNotFound
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "project.delete",
		ResourceType: "project", ResourceID: projectID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) ListEnvironments(ctx context.Context, principalID, orgID, projectID string) ([]Environment, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Project, projectID, authorization.ReadMetadata, "environment.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT e.environment_id, e.organization_id, e.project_id, e.slug, e.display_name, e.created_at
		FROM environments e JOIN projects p USING (organization_id, project_id)
		WHERE e.organization_id = $1 AND e.project_id = $2 AND e.status = 'active' AND p.status = 'active'
		ORDER BY e.slug, e.environment_id`, orgID, projectID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]Environment, 0)
	for rows.Next() {
		var item Environment
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Slug, &item.DisplayName, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "environment.list", "project", projectID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) GetEnvironment(ctx context.Context, principalID, orgID, projectID, environmentID string) (Environment, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Environment, environmentID, authorization.ReadMetadata, "environment.read"); err != nil {
		return Environment{}, err
	}
	var item Environment
	err := s.pool.QueryRow(ctx, `SELECT e.environment_id, e.organization_id, e.project_id, e.slug, e.display_name, e.created_at
		FROM environments e JOIN projects p USING (organization_id, project_id)
		JOIN organizations o USING (organization_id)
		WHERE e.organization_id = $1 AND e.project_id = $2 AND e.environment_id = $3
		AND e.status = 'active' AND p.status = 'active' AND o.status = 'active'`, orgID, projectID, environmentID).
		Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Slug, &item.DisplayName, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "environment.read", "environment", environmentID, "success"); err != nil {
		return Environment{}, err
	}
	return item, nil
}

func (s *Service) CreateEnvironment(ctx context.Context, principalID, orgID, projectID, slug, displayName, requestID string) (Environment, error) {
	if !validComponent(slug) || strings.TrimSpace(displayName) == "" || len(displayName) > 255 {
		return Environment{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Project, projectID, authorization.ManageOrg, "environment.create"); err != nil {
		return Environment{}, err
	}
	environmentID, err := randomID()
	if err != nil {
		return Environment{}, ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Environment{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	command, err := tx.Exec(ctx, `INSERT INTO environments (organization_id, project_id, environment_id, slug, display_name)
		SELECT $1,$2,$3,$4,$5 WHERE EXISTS (SELECT 1 FROM projects WHERE organization_id = $1 AND project_id = $2 AND status = 'active')`,
		orgID, projectID, environmentID, slug, strings.TrimSpace(displayName))
	if err != nil || command.RowsAffected() != 1 {
		return Environment{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "environment.create",
		ResourceType: "environment", ResourceID: environmentID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Environment{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Environment{}, ErrUnavailable
	}
	return Environment{ID: environmentID, OrganizationID: orgID, ProjectID: projectID, Slug: slug, DisplayName: strings.TrimSpace(displayName), CreatedAt: time.Now().UTC()}, nil
}

func (s *Service) UpdateEnvironment(ctx context.Context, principalID, orgID, projectID, environmentID, displayName, requestID string) (Environment, error) {
	if strings.TrimSpace(displayName) == "" || len(displayName) > 255 {
		return Environment{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Environment, environmentID, authorization.ManageOrg, "environment.update"); err != nil {
		return Environment{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Environment{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var item Environment
	err = tx.QueryRow(ctx, `UPDATE environments SET display_name = $4, updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND status = 'active'
		RETURNING environment_id, organization_id, project_id, slug, display_name, created_at`,
		orgID, projectID, environmentID, strings.TrimSpace(displayName)).Scan(
		&item.ID, &item.OrganizationID, &item.ProjectID, &item.Slug, &item.DisplayName, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "environment.update",
		ResourceType: "environment", ResourceID: environmentID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Environment{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Environment{}, ErrUnavailable
	}
	return item, nil
}

func (s *Service) DeleteEnvironment(ctx context.Context, principalID, orgID, projectID, environmentID, requestID string) error {
	if err := s.authorize(ctx, principalID, orgID, authorization.Environment, environmentID, authorization.ManageOrg, "environment.delete"); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	command, err := tx.Exec(ctx, `UPDATE environments SET status = 'deleted', updated_at = now()
		WHERE organization_id = $1 AND project_id = $2 AND environment_id = $3 AND status = 'active'`,
		orgID, projectID, environmentID)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return ErrNotFound
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "environment.delete",
		ResourceType: "environment", ResourceID: environmentID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}
