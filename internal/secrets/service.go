// Package secrets provides tenant-scoped secret metadata and version operations.
package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/authorization"
	"github.com/rivergate-dev/rivergate/internal/cryptography"
	"github.com/rivergate-dev/rivergate/internal/identity"
	"github.com/rivergate-dev/rivergate/internal/keymanagement"
)

const maxSecretSize = cryptography.MaxPlaintextSize

var (
	ErrForbidden      = errors.New("operation is not authorized")
	ErrNotFound       = errors.New("resource not found")
	ErrConflict       = errors.New("resource already exists or is unavailable")
	ErrInvalid        = errors.New("invalid request")
	ErrUnavailable    = errors.New("secret service is unavailable")
	componentPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	secretNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

type Service struct {
	pool       *pgxpool.Pool
	audit      *audit.PostgresStore
	identities *identity.Store
	keys       *keymanagement.Service
}

func NewService(pool *pgxpool.Pool, auditStore *audit.PostgresStore, identities *identity.Store, keys *keymanagement.Service) (*Service, error) {
	if pool == nil || auditStore == nil || identities == nil || keys == nil {
		return nil, errors.New("PostgreSQL, audit, identity and key-management services are required")
	}
	return &Service{pool: pool, audit: auditStore, identities: identities, keys: keys}, nil
}

type Organization struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
}

type Project struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
}

type Environment struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	CreatedAt      time.Time `json:"created_at"`
}

type Secret struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      string     `json:"project_id"`
	EnvironmentID  string     `json:"environment_id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Type           string     `json:"type"`
	Tags           []string   `json:"tags"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Version        int        `json:"version"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type Version struct {
	ID        string    `json:"id"`
	Number    int       `json:"number"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

type Member struct {
	PrincipalID string `json:"principal_id"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

type SecretInput struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Type        string     `json:"type"`
	Tags        []string   `json:"tags"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Value       string     `json:"value"`
}

func (s *Service) ListOrganizations(ctx context.Context, principalID string) ([]Organization, error) {
	rows, err := s.pool.Query(ctx, `SELECT o.organization_id, o.slug, o.display_name, o.created_at
		FROM organizations o JOIN organization_memberships m USING (organization_id)
		WHERE m.principal_id = $1 AND m.status = 'active' AND o.status = 'active'
		ORDER BY o.slug, o.organization_id`, principalID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]Organization, 0)
	for rows.Next() {
		var item Organization
		if err := rows.Scan(&item.ID, &item.Slug, &item.DisplayName, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		result = append(result, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, identity.SystemOrganization, principalID, "organization.list", "organization-collection", principalID, "success"); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) GetOrganization(ctx context.Context, principalID, orgID string) (Organization, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ReadMetadata, "organization.read"); err != nil {
		return Organization{}, err
	}
	var item Organization
	err := s.pool.QueryRow(ctx, `SELECT organization_id, slug, display_name, created_at FROM organizations
		WHERE organization_id = $1 AND status = 'active'`, orgID).
		Scan(&item.ID, &item.Slug, &item.DisplayName, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "organization.read", "organization", orgID, "success"); err != nil {
		return Organization{}, err
	}
	return item, nil
}

func (s *Service) UpdateOrganization(ctx context.Context, principalID, orgID, displayName, requestID string) (Organization, error) {
	if strings.TrimSpace(displayName) == "" || len(displayName) > 255 {
		return Organization{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManageOrg, "organization.update"); err != nil {
		return Organization{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Organization{}, ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var item Organization
	err = tx.QueryRow(ctx, `UPDATE organizations SET display_name = $2
		WHERE organization_id = $1 AND status = 'active'
		RETURNING organization_id, slug, display_name, created_at`, orgID, strings.TrimSpace(displayName)).
		Scan(&item.ID, &item.Slug, &item.DisplayName, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	if err != nil {
		return Organization{}, ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "organization.update",
		ResourceType: "organization", ResourceID: orgID, Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Organization{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Organization{}, ErrUnavailable
	}
	return item, nil
}

func (s *Service) CreateOrganization(ctx context.Context, principalID, slug, displayName, requestID string) (Organization, error) {
	if !validComponent(slug) || strings.TrimSpace(displayName) == "" || len(displayName) > 255 {
		return Organization{}, ErrInvalid
	}
	allowed, err := s.identities.AuthorizeSystem(ctx, principalID, authorization.ManageIdentity)
	if err != nil {
		return Organization{}, ErrUnavailable
	}
	if !allowed {
		return Organization{}, s.deny(ctx, identity.SystemOrganization, principalID, "organization.create", "organization", "create")
	}
	orgID, err := randomID()
	if err != nil {
		return Organization{}, ErrUnavailable
	}
	if err := s.identities.CreateOrganization(ctx, principalID, orgID, slug, strings.TrimSpace(displayName), requestID); err != nil {
		// A prior request may have committed the organization before key
		// provisioning failed. Let its owner retry to finish provisioning.
		var existing Organization
		lookupErr := s.pool.QueryRow(ctx, `SELECT o.organization_id, o.slug, o.display_name, o.created_at
			FROM organizations o JOIN organization_memberships m USING (organization_id)
			WHERE o.slug = $1 AND m.principal_id = $2 AND m.role = 'owner' AND m.status = 'active' AND o.status = 'active'`,
			slug, principalID).Scan(&existing.ID, &existing.Slug, &existing.DisplayName, &existing.CreatedAt)
		if lookupErr != nil {
			return Organization{}, ErrConflict
		}
		if existing.DisplayName != strings.TrimSpace(displayName) {
			return Organization{}, ErrConflict
		}
		actor := keymanagement.Actor{Type: "human", ID: principalID, RequestID: requestID}
		if err := s.ensureOrganizationKey(ctx, existing.ID, actor); err != nil {
			return Organization{}, ErrUnavailable
		}
		return existing, nil
	}
	actor := keymanagement.Actor{Type: "human", ID: principalID, RequestID: requestID}
	if err := s.ensureOrganizationKey(ctx, orgID, actor); err != nil {
		return Organization{}, ErrUnavailable
	}
	var item Organization
	if err := s.pool.QueryRow(ctx, `SELECT organization_id, slug, display_name, created_at FROM organizations WHERE organization_id = $1`, orgID).
		Scan(&item.ID, &item.Slug, &item.DisplayName, &item.CreatedAt); err != nil {
		return Organization{}, ErrUnavailable
	}
	return item, nil
}

func (s *Service) ListMembers(ctx context.Context, principalID, orgID string) ([]Member, error) {
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManageOrg, "organization.members.list"); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT m.principal_id, m.role, m.status, i.email, i.display_name
		FROM organization_memberships m JOIN identities i USING (principal_id)
		WHERE m.organization_id = $1 ORDER BY m.created_at, m.principal_id`, orgID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]Member, 0)
	for rows.Next() {
		var item Member
		if err := rows.Scan(&item.PrincipalID, &item.Role, &item.Status, &item.Email, &item.DisplayName); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "organization.members.list", "organization", orgID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) GrantMember(ctx context.Context, principalID, orgID, memberID, roleValue, requestID string) error {
	role := authorization.Role(roleValue)
	if memberID == "" || !validMemberRole(role) {
		return ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManageOrg, "organization.membership.grant"); err != nil {
		return err
	}
	if err := s.identities.GrantOrganizationRole(ctx, principalID, memberID, orgID, role, requestID); err != nil {
		if auditErr := s.record(ctx, orgID, principalID, "organization.membership.grant", "identity", memberID, "failure"); auditErr != nil {
			return auditErr
		}
		return ErrForbidden
	}
	return nil
}

func (s *Service) RevokeMember(ctx context.Context, principalID, orgID, memberID, requestID string) error {
	if memberID == "" {
		return ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManageOrg, "organization.membership.revoke"); err != nil {
		return err
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM organization_memberships
		WHERE organization_id = $1 AND principal_id = $2 AND status = 'active')`, orgID, memberID).Scan(&exists); err != nil {
		return ErrUnavailable
	}
	if !exists {
		return ErrNotFound
	}
	if err := s.identities.RevokeOrganizationMembership(ctx, principalID, memberID, orgID, requestID); err != nil {
		if auditErr := s.record(ctx, orgID, principalID, "organization.membership.revoke", "identity", memberID, "failure"); auditErr != nil {
			return auditErr
		}
		return ErrConflict
	}
	return nil
}

func (s *Service) ListPolicyBindings(ctx context.Context, principalID, orgID, scopeType, scopeID string) ([]identity.PolicyBinding, error) {
	if !validScopedPolicyScope(authorization.ScopeType(scopeType)) || scopeID == "" {
		return nil, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManagePolicy, "policy.binding.list"); err != nil {
		return nil, err
	}
	if err := s.validatePolicyTarget(ctx, orgID, authorization.ScopeType(scopeType), scopeID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT binding_id, organization_id, principal_id, scope_type, scope_id, role, status, created_at
		FROM policy_bindings WHERE organization_id = $1 AND scope_type = $2 AND scope_id = $3
		ORDER BY principal_id, role, binding_id`, orgID, scopeType, scopeID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]identity.PolicyBinding, 0)
	for rows.Next() {
		var item identity.PolicyBinding
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.PrincipalID, &item.ScopeType,
			&item.ScopeID, &item.Role, &item.Status, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, orgID, principalID, "policy.binding.list", "policy-scope", scopeID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) GrantPolicyBinding(ctx context.Context, principalID, orgID, memberID, scopeType, scopeID, role, requestID string) (identity.PolicyBinding, error) {
	scope := authorization.ScopeType(scopeType)
	if !validScopedPolicyScope(scope) || memberID == "" || scopeID == "" || !validMemberRole(authorization.Role(role)) {
		return identity.PolicyBinding{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManagePolicy, "policy.binding.grant"); err != nil {
		return identity.PolicyBinding{}, err
	}
	if err := s.validatePolicyTarget(ctx, orgID, scope, scopeID); err != nil {
		return identity.PolicyBinding{}, err
	}
	item, err := s.identities.GrantPolicyBinding(ctx, principalID, memberID, orgID, scope, scopeID,
		authorization.Role(role), requestID)
	if err != nil {
		if auditErr := s.record(ctx, orgID, principalID, "policy.binding.grant", "policy-scope", scopeID, "failure"); auditErr != nil {
			return identity.PolicyBinding{}, auditErr
		}
		return identity.PolicyBinding{}, ErrConflict
	}
	return item, nil
}

func (s *Service) RevokePolicyBinding(ctx context.Context, principalID, orgID, bindingID, requestID string) error {
	if bindingID == "" {
		return ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManagePolicy, "policy.binding.revoke"); err != nil {
		return err
	}
	err := s.identities.RevokePolicyBinding(ctx, principalID, orgID, bindingID, requestID)
	if err != nil {
		if auditErr := s.record(ctx, orgID, principalID, "policy.binding.revoke", "policy-binding", bindingID, "failure"); auditErr != nil {
			return auditErr
		}
		return ErrNotFound
	}
	return nil
}

func validScopedPolicyScope(scope authorization.ScopeType) bool {
	return scope == authorization.Project || scope == authorization.Environment || scope == authorization.Secret
}

func (s *Service) validatePolicyTarget(ctx context.Context, orgID string, scope authorization.ScopeType, scopeID string) error {
	var exists bool
	var query string
	switch scope {
	case authorization.Project:
		query = `SELECT EXISTS (SELECT 1 FROM projects WHERE organization_id = $1 AND project_id = $2 AND status = 'active')`
	case authorization.Environment:
		query = `SELECT EXISTS (SELECT 1 FROM environments e JOIN projects p USING (organization_id, project_id)
			WHERE e.organization_id = $1 AND e.environment_id = $2 AND e.status = 'active' AND p.status = 'active')`
	case authorization.Secret:
		query = `SELECT EXISTS (SELECT 1 FROM secrets s
			JOIN environments e USING (organization_id, project_id, environment_id)
			JOIN projects p USING (organization_id, project_id)
			WHERE s.organization_id = $1 AND s.secret_id = $2 AND s.status = 'active'
			AND e.status = 'active' AND p.status = 'active')`
	default:
		return ErrInvalid
	}
	if err := s.pool.QueryRow(ctx, query, orgID, scopeID).Scan(&exists); err != nil {
		return ErrUnavailable
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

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
		plaintext, decryptErr = cryptography.Decrypt(old.Envelope, resourceContext(orgID, projectID, environmentID, secretID, old.VersionID), projectKey, old.ProjectKeyID, old.ProjectKeyVersion)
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
	if err := s.authorize(ctx, principalID, orgID, authorization.Secret, secretID, authorization.ReadValue, "secret.read"); err != nil {
		return "", err
	}
	if err := s.validateEnvironment(ctx, orgID, projectID, environmentID); err != nil {
		return "", err
	}
	stored, err := s.loadVersion(ctx, orgID, projectID, environmentID, secretID, versionNumber)
	if err != nil {
		return "", err
	}
	auditService, err := audit.NewService(s.audit)
	if err != nil {
		return "", ErrUnavailable
	}
	var plaintext []byte
	plaintext, err = auditService.ReadSecret(ctx, audit.Event{
		Organization: orgID, ActorType: "human", ActorID: principalID, Action: "secret.read",
		ResourceType: "secret-version", ResourceID: stored.VersionID, Outcome: "success", RequestID: requestID,
	}, func(ctx context.Context) ([]byte, error) {
		var value []byte
		keyRef := keymanagement.Reference{ID: stored.ProjectKeyID, Version: stored.ProjectKeyVersion}
		useErr := s.keys.WithProjectKeyVersion(ctx, orgID, projectID, keyRef, func(projectKey []byte, _ keymanagement.Reference) error {
			var decryptErr error
			value, decryptErr = cryptography.Decrypt(stored.Envelope, resourceContext(orgID, projectID, environmentID, secretID, stored.VersionID), projectKey, stored.ProjectKeyID, stored.ProjectKeyVersion)
			return decryptErr
		})
		if useErr != nil {
			clear(value)
			return nil, useErr
		}
		return value, nil
	})
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(plaintext)
	return string(plaintext), nil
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

type storedVersion struct {
	VersionID         string
	ProjectKeyID      string
	ProjectKeyVersion uint32
	Envelope          cryptography.Envelope
}

func (s *Service) loadVersion(ctx context.Context, orgID, projectID, environmentID, secretID string, versionNumber int) (storedVersion, error) {
	var row storedVersion
	var format, aadVersion, dekVersion int
	err := s.pool.QueryRow(ctx, `SELECT version_id, project_key_id, project_key_version, dek_id, dek_version,
		envelope_format, aad_version, algorithm, nonce, ciphertext, wrapped_dek FROM secret_versions v
		JOIN secrets s USING (organization_id, project_id, environment_id, secret_id)
		JOIN environments e USING (organization_id, project_id, environment_id)
		JOIN projects p USING (organization_id, project_id)
		JOIN organizations o USING (organization_id)
		WHERE v.organization_id = $1 AND v.project_id = $2 AND v.environment_id = $3 AND v.secret_id = $4
		AND v.version_number = $5 AND s.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > now())
		AND e.status = 'active' AND p.status = 'active' AND o.status = 'active'`,
		orgID, projectID, environmentID, secretID, versionNumber).Scan(
		&row.VersionID, &row.ProjectKeyID, &row.ProjectKeyVersion, &row.Envelope.DEKID, &dekVersion,
		&format, &aadVersion, &row.Envelope.Algorithm, &row.Envelope.Nonce, &row.Envelope.Ciphertext, &row.Envelope.WrappedDEK)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedVersion{}, ErrNotFound
	}
	if err != nil {
		return storedVersion{}, ErrUnavailable
	}
	row.Envelope.FormatVersion = uint16(format)
	row.Envelope.AADVersion = uint16(aadVersion)
	row.Envelope.DEKVersion = uint32(dekVersion)
	row.Envelope.ProjectKeyID = row.ProjectKeyID
	row.Envelope.ProjectKeyVersion = row.ProjectKeyVersion
	return row, nil
}

func (s *Service) encrypt(ctx context.Context, orgID, projectID, environmentID, secretID, versionID string, value []byte) (cryptography.Envelope, keymanagement.Reference, error) {
	var result cryptography.Envelope
	var ref keymanagement.Reference
	err := s.keys.WithProjectKey(ctx, orgID, projectID, func(projectKey []byte, active keymanagement.Reference) error {
		var err error
		result, err = cryptography.Encrypt(value, resourceContext(orgID, projectID, environmentID, secretID, versionID), projectKey, active.ID, active.Version)
		ref = active
		return err
	})
	return result, ref, err
}

func insertVersion(ctx context.Context, tx pgx.Tx, orgID, projectID, environmentID, secretID string,
	versionNumber int, versionID string, keyRef keymanagement.Reference, envelope cryptography.Envelope, principalID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO secret_versions (organization_id, project_id, environment_id, secret_id,
		version_number, version_id, envelope_format, aad_version, algorithm, project_key_id, project_key_version,
		dek_id, dek_version, nonce, ciphertext, wrapped_dek, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		orgID, projectID, environmentID, secretID, versionNumber, versionID, envelope.FormatVersion, envelope.AADVersion,
		envelope.Algorithm, keyRef.ID, keyRef.Version, envelope.DEKID, envelope.DEKVersion,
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
	err := s.audit.Append(ctx, audit.Event{Organization: orgID, ActorType: "human", ActorID: principalID,
		Action: action, ResourceType: resourceType, ResourceID: resourceID,
		Outcome: "denied", RequestID: requestID})
	if err != nil {
		return ErrUnavailable
	}
	return ErrForbidden
}

func (s *Service) record(ctx context.Context, orgID, principalID, action, resourceType, resourceID, outcome string) error {
	err := s.audit.Append(ctx, audit.Event{Organization: orgID, ActorType: "human", ActorID: principalID,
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

func resourceContext(orgID, projectID, environmentID, secretID, versionID string) cryptography.ResourceContext {
	return cryptography.ResourceContext{OrganizationID: orgID, ProjectID: projectID, EnvironmentID: environmentID, SecretID: secretID, VersionID: versionID, FormatVersion: cryptography.EnvelopeFormatVersion}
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
		authorization.Auditor, authorization.Operator:
		return true
	default:
		return false
	}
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
