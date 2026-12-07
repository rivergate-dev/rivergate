package secrets

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"github.com/rivergate-dev/rivergate/internal/platform/tenancy"
)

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

func (s *Service) ListPolicyBindings(ctx context.Context, principalID, orgID, scopeType, scopeID string) ([]tenancy.PolicyBinding, error) {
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
	items := make([]tenancy.PolicyBinding, 0)
	for rows.Next() {
		var item tenancy.PolicyBinding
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

func (s *Service) GrantPolicyBinding(ctx context.Context, principalID, orgID, memberID, scopeType, scopeID, role, requestID string) (tenancy.PolicyBinding, error) {
	scope := authorization.ScopeType(scopeType)
	if !validScopedPolicyScope(scope) || memberID == "" || scopeID == "" || !validPolicyRole(authorization.Role(role)) {
		return tenancy.PolicyBinding{}, ErrInvalid
	}
	if err := s.authorize(ctx, principalID, orgID, authorization.Organization, orgID, authorization.ManagePolicy, "policy.binding.grant"); err != nil {
		return tenancy.PolicyBinding{}, err
	}
	if err := s.validatePolicyTarget(ctx, orgID, scope, scopeID); err != nil {
		return tenancy.PolicyBinding{}, err
	}
	item, err := s.identities.GrantPolicyBinding(ctx, principalID, memberID, orgID, scope, scopeID,
		authorization.Role(role), requestID)
	if err != nil {
		if auditErr := s.record(ctx, orgID, principalID, "policy.binding.grant", "policy-scope", scopeID, "failure"); auditErr != nil {
			return tenancy.PolicyBinding{}, auditErr
		}
		return tenancy.PolicyBinding{}, ErrConflict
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
