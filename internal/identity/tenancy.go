package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/authorization"
)

var tenantIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// CreateOrganization creates the tenant anchor and initial owner atomically.
// Only a one-time bootstrapped system administrator may create an organization.
func (s *Store) CreateOrganization(ctx context.Context, actorID, organizationID, slug, displayName, requestID string) error {
	if actorID == "" || !tenantIDPattern.MatchString(organizationID) || !tenantIDPattern.MatchString(slug) ||
		displayName == "" || len(displayName) > 255 || requestID == "" {
		return errors.New("invalid organization creation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin organization creation")
	}
	defer tx.Rollback(context.Background())
	var isSystemAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING (principal_id)
		WHERE b.principal_id = $1 AND b.role = 'system_admin' AND i.status = 'active')`, actorID).Scan(&isSystemAdmin); err != nil || !isSystemAdmin {
		return errors.New("organization creation is not authorized")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organizations (organization_id, slug, display_name) VALUES ($1,$2,$3)`,
		organizationID, slug, displayName); err != nil {
		return errors.New("create organization")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organization_memberships (organization_id, principal_id, role)
		VALUES ($1,$2,'owner')`, organizationID, actorID); err != nil {
		return errors.New("create initial organization owner")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO policy_bindings
		(binding_id, organization_id, principal_id, scope_type, scope_id, role)
		VALUES ($1,$2,$3,'organization',$2,'owner')`, requestID, organizationID, actorID); err != nil {
		return errors.New("create initial organization policy binding")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
		Action: "organization.create", ResourceType: "organization", ResourceID: organizationID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist organization creation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit organization creation")
	}
	return nil
}

// GrantOrganizationRole grants or updates a tenant membership and its policy
// binding in one audited transaction. An admin cannot grant another owner.
func (s *Store) GrantOrganizationRole(ctx context.Context, actorID, principalID, organizationID string,
	role authorization.Role, requestID string) error {
	if actorID == "" || principalID == "" || !tenantIDPattern.MatchString(organizationID) || requestID == "" || !validTenantRole(role) {
		return errors.New("invalid organization membership request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin organization membership change")
	}
	defer tx.Rollback(context.Background())
	var lockedOrganizationID, organizationStatus string
	if err := tx.QueryRow(ctx, `SELECT organization_id, status FROM organizations WHERE organization_id = $1 FOR UPDATE`, organizationID).Scan(&lockedOrganizationID, &organizationStatus); err != nil || organizationStatus != "active" {
		return errors.New("organization is unavailable")
	}
	var actorRole authorization.Role
	err = tx.QueryRow(ctx, `SELECT m.role FROM organization_memberships m JOIN identities i USING (principal_id)
		WHERE m.organization_id = $1 AND m.principal_id = $2 AND m.status = 'active' AND i.status = 'active' FOR UPDATE OF m`,
		organizationID, actorID).Scan(&actorRole)
	if err != nil || (actorRole != authorization.Owner && actorRole != authorization.Admin) ||
		(actorRole == authorization.Admin && role == authorization.Owner) {
		return errors.New("organization membership change is not authorized")
	}
	var targetActive bool
	if err := tx.QueryRow(ctx, `SELECT status = 'active' FROM identities WHERE principal_id = $1`, principalID).Scan(&targetActive); err != nil || !targetActive {
		return errors.New("target identity is unavailable")
	}
	var targetRole authorization.Role
	err = tx.QueryRow(ctx, `SELECT role FROM organization_memberships WHERE organization_id = $1
		AND principal_id = $2 FOR UPDATE`, organizationID, principalID).Scan(&targetRole)
	if err == nil && targetRole == authorization.Owner && role != authorization.Owner {
		var owners int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM organization_memberships WHERE organization_id = $1
			AND role = 'owner' AND status = 'active'`, organizationID).Scan(&owners); err != nil || owners <= 1 {
			return errors.New("organization must retain at least one active owner")
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return errors.New("read organization membership")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organization_memberships (organization_id, principal_id, role)
		VALUES ($1,$2,$3) ON CONFLICT (organization_id, principal_id) DO UPDATE
		SET role = EXCLUDED.role, status = 'active'`, organizationID, principalID, string(role)); err != nil {
		return errors.New("write organization membership")
	}
	if _, err := tx.Exec(ctx, `UPDATE policy_bindings SET status = 'revoked'
		WHERE organization_id = $1 AND principal_id = $2 AND scope_type = 'organization' AND scope_id = $1 AND status = 'active'`,
		organizationID, principalID); err != nil {
		return errors.New("replace organization policy binding")
	}
	bindingID := requestID + "-binding"
	if _, err := tx.Exec(ctx, `INSERT INTO policy_bindings
		(binding_id, organization_id, principal_id, scope_type, scope_id, role)
		VALUES ($1,$2,$3,'organization',$2,$4)
		ON CONFLICT (organization_id, principal_id, scope_type, scope_id, role)
		DO UPDATE SET status = 'active'`, bindingID, organizationID, principalID, string(role)); err != nil {
		return errors.New("write organization policy binding")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: "human", ActorID: actorID,
		Action: "organization.membership.grant", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist membership audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit organization membership change")
	}
	return nil
}

func (s *Store) Authorize(ctx context.Context, principalID, organizationID string,
	scope authorization.ScopeType, scopeID string, action authorization.Action) (bool, error) {
	if principalID == "" || !tenantIDPattern.MatchString(organizationID) || !authorization.ValidScope(scope) ||
		!tenantIDPattern.MatchString(scopeID) || action == "" || (scope == authorization.Organization && scopeID != organizationID) {
		return false, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT b.role FROM policy_bindings b
		JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
		JOIN identities i ON i.principal_id = b.principal_id
		JOIN organizations o ON o.organization_id = b.organization_id
		WHERE b.organization_id = $1 AND b.principal_id = $2 AND b.status = 'active'
		AND m.status = 'active' AND i.status = 'active' AND o.status = 'active' AND
		((b.scope_type = $3 AND b.scope_id = $4) OR (b.scope_type = 'organization' AND b.scope_id = $1))`,
		organizationID, principalID, string(scope), scopeID)
	if err != nil {
		return false, errors.New("read authorization policy")
	}
	defer rows.Close()
	for rows.Next() {
		var role authorization.Role
		if err := rows.Scan(&role); err != nil {
			return false, errors.New("read authorization policy")
		}
		if authorization.Allows(role, action) {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.New("read authorization policy")
	}
	return false, nil
}

func (s *Store) AuthorizeSystem(ctx context.Context, principalID string, action authorization.Action) (bool, error) {
	if principalID == "" || action == "" || !authorization.Allows(authorization.SystemAdmin, action) {
		return false, nil
	}
	var allowed bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING (principal_id)
		WHERE b.principal_id = $1 AND b.role = 'system_admin' AND i.status = 'active')`, principalID).Scan(&allowed)
	if err != nil {
		return false, errors.New("read system authorization")
	}
	return allowed, nil
}

func validTenantRole(role authorization.Role) bool {
	switch role {
	case authorization.Owner, authorization.Admin, authorization.Developer, authorization.SecretReader,
		authorization.Auditor, authorization.Operator:
		return true
	default:
		return false
	}
}
