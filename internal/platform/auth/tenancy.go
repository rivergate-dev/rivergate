package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/authorization"
)

var tenantIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type PolicyBinding struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	PrincipalID    string    `json:"principal_id"`
	ScopeType      string    `json:"scope_type"`
	ScopeID        string    `json:"scope_id"`
	Role           string    `json:"role"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}

// CreateOrganization creates the tenant anchor and initial owner atomically.
// Only an explicitly authorized system administrator may create an organization.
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
		WHERE b.principal_id = $1 AND b.role = 'system_admin' AND i.status = 'active' AND i.identity_type='human')`, actorID).Scan(&isSystemAdmin); err != nil || !isSystemAdmin {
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
	var targetIdentityType string
	if err := tx.QueryRow(ctx, `SELECT status = 'active', identity_type FROM identities WHERE principal_id = $1`, principalID).Scan(&targetActive, &targetIdentityType); err != nil || !targetActive {
		return errors.New("target identity is unavailable")
	}
	if (targetIdentityType == "machine") != (role == authorization.Machine) {
		return errors.New("machine identities require membership-only role and human identities cannot receive it")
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
	policyRevocationQuery := `UPDATE policy_bindings SET status = 'revoked'
		WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'
		AND scope_type = 'organization' AND scope_id = $1`
	if role == authorization.Machine {
		policyRevocationQuery = `UPDATE policy_bindings SET status = 'revoked'
			WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'`
	}
	if _, err := tx.Exec(ctx, policyRevocationQuery, organizationID, principalID); err != nil {
		return errors.New("revoke prior policy bindings")
	}
	if role != authorization.Machine {
		bindingID := requestID + "-binding"
		if _, err := tx.Exec(ctx, `INSERT INTO policy_bindings
			(binding_id, organization_id, principal_id, scope_type, scope_id, role)
			VALUES ($1,$2,$3,'organization',$2,$4)
			ON CONFLICT (organization_id, principal_id, scope_type, scope_id, role)
			DO UPDATE SET status = 'active'`, bindingID, organizationID, principalID, string(role)); err != nil {
			return errors.New("write organization policy binding")
		}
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

// RevokeOrganizationMembership suspends a tenant member and revokes all of
// their active organization, project, environment, and secret bindings.
func (s *Store) RevokeOrganizationMembership(ctx context.Context, actorID, principalID, organizationID, requestID string) error {
	if actorID == "" || principalID == "" || !tenantIDPattern.MatchString(organizationID) || requestID == "" {
		return errors.New("invalid organization membership revocation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin organization membership revocation")
	}
	defer tx.Rollback(context.Background())
	var organizationStatus string
	if err := tx.QueryRow(ctx, `SELECT status FROM organizations WHERE organization_id = $1 FOR UPDATE`, organizationID).Scan(&organizationStatus); err != nil || organizationStatus != "active" {
		return errors.New("organization is unavailable")
	}
	var actorRole authorization.Role
	err = tx.QueryRow(ctx, `SELECT m.role FROM organization_memberships m JOIN identities i USING (principal_id)
		WHERE m.organization_id = $1 AND m.principal_id = $2 AND m.status = 'active' AND i.status = 'active' FOR UPDATE OF m`,
		organizationID, actorID).Scan(&actorRole)
	if err != nil || (actorRole != authorization.Owner && actorRole != authorization.Admin) {
		return errors.New("organization membership change is not authorized")
	}
	var targetRole authorization.Role
	err = tx.QueryRow(ctx, `SELECT role FROM organization_memberships
		WHERE organization_id = $1 AND principal_id = $2 AND status = 'active' FOR UPDATE`,
		organizationID, principalID).Scan(&targetRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("organization membership is unavailable")
	}
	if err != nil {
		return errors.New("read organization membership")
	}
	if targetRole == authorization.Owner {
		var activeOwners int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM organization_memberships
			WHERE organization_id = $1 AND role = 'owner' AND status = 'active'`, organizationID).Scan(&activeOwners); err != nil || activeOwners <= 1 {
			return errors.New("organization must retain at least one active owner")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE organization_memberships SET status = 'suspended'
		WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'`, organizationID, principalID); err != nil {
		return errors.New("suspend organization membership")
	}
	if _, err := tx.Exec(ctx, `UPDATE policy_bindings SET status = 'revoked'
		WHERE organization_id = $1 AND principal_id = $2 AND status = 'active'`, organizationID, principalID); err != nil {
		return errors.New("revoke member policy bindings")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: "human", ActorID: actorID,
		Action: "organization.membership.revoke", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist membership revocation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit organization membership revocation")
	}
	return nil
}

func (s *Store) Authorize(ctx context.Context, principalID, organizationID string,
	scope authorization.ScopeType, scopeID string, action authorization.Action) (bool, error) {
	var identityType string
	if err := s.pool.QueryRow(ctx, `SELECT identity_type FROM identities WHERE principal_id=$1 AND status='active'`, principalID).Scan(&identityType); err != nil {
		return false, errors.New("read authorization principal")
	}
	if identityType == "machine" && action != authorization.ReadMetadata && action != authorization.ReadValue {
		return false, nil
	}
	return authorizeUsing(ctx, s.pool, principalID, organizationID, scope, scopeID, action)
}

type policyQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func authorizeUsing(ctx context.Context, queryer policyQueryer, principalID, organizationID string,
	scope authorization.ScopeType, scopeID string, action authorization.Action) (bool, error) {
	if principalID == "" || !tenantIDPattern.MatchString(organizationID) || !authorization.ValidScope(scope) ||
		!tenantIDPattern.MatchString(scopeID) || action == "" || (scope == authorization.Organization && scopeID != organizationID) {
		return false, nil
	}
	rows, err := queryer.Query(ctx, `SELECT b.role FROM policy_bindings b
		JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
		JOIN identities i ON i.principal_id = b.principal_id
		JOIN organizations o ON o.organization_id = b.organization_id
		WHERE b.organization_id = $1 AND b.principal_id = $2 AND b.status = 'active'
		AND m.status = 'active' AND i.status = 'active' AND o.status = 'active' AND (
			(b.scope_type = 'organization' AND b.scope_id = $1) OR
			(b.scope_type = $3 AND b.scope_id = $4) OR
			($3 IN ('environment', 'secret') AND b.scope_type = 'project' AND b.scope_id =
				CASE $3
					WHEN 'environment' THEN (SELECT e.project_id FROM environments e
						WHERE e.organization_id = $1 AND e.environment_id = $4)
					WHEN 'secret' THEN (SELECT s.project_id FROM secrets s
						WHERE s.organization_id = $1 AND s.secret_id = $4)
				END) OR
			($3 = 'secret' AND b.scope_type = 'environment' AND b.scope_id =
				(SELECT s.environment_id FROM secrets s WHERE s.organization_id = $1 AND s.secret_id = $4))
		)`, organizationID, principalID, string(scope), scopeID)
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

// GrantPolicyBinding creates or reactivates a non-organization binding. The
// actor's policy-management permission, target membership, binding and audit
// event are checked or persisted in one transaction.
func (s *Store) GrantPolicyBinding(ctx context.Context, actorID, principalID, organizationID string,
	scope authorization.ScopeType, scopeID string, role authorization.Role, requestID string) (PolicyBinding, error) {
	if actorID == "" || principalID == "" || !tenantIDPattern.MatchString(organizationID) ||
		!validScopedPolicyScope(scope) || !tenantIDPattern.MatchString(scopeID) ||
		!validPolicyRole(role) || requestID == "" {
		return PolicyBinding{}, errors.New("invalid policy binding request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return PolicyBinding{}, errors.New("begin policy binding change")
	}
	defer tx.Rollback(context.Background())
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM organizations WHERE organization_id = $1 FOR UPDATE`, organizationID).Scan(&status); err != nil || status != "active" {
		return PolicyBinding{}, errors.New("organization is unavailable")
	}
	allowed, err := authorizeUsing(ctx, tx, actorID, organizationID, scope, scopeID, authorization.ManagePolicy)
	if err != nil || !allowed {
		return PolicyBinding{}, errors.New("policy binding change is not authorized")
	}
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM organization_memberships m JOIN identities i USING (principal_id)
		WHERE m.organization_id = $1 AND m.principal_id = $2 AND m.status = 'active' AND i.status = 'active')`,
		organizationID, principalID).Scan(&member); err != nil || !member {
		return PolicyBinding{}, errors.New("target identity is not an active organization member")
	}
	bindingID, err := randomID()
	if err != nil {
		return PolicyBinding{}, errors.New("generate policy binding identifier")
	}
	var binding PolicyBinding
	err = tx.QueryRow(ctx, `INSERT INTO policy_bindings
		(binding_id, organization_id, principal_id, scope_type, scope_id, role)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (organization_id, principal_id, scope_type, scope_id, role)
		DO UPDATE SET status = 'active'
		RETURNING binding_id, organization_id, principal_id, scope_type, scope_id, role, status, created_at`,
		bindingID, organizationID, principalID, string(scope), scopeID, string(role)).Scan(
		&binding.ID, &binding.OrganizationID, &binding.PrincipalID, &binding.ScopeType,
		&binding.ScopeID, &binding.Role, &binding.Status, &binding.CreatedAt)
	if err != nil {
		return PolicyBinding{}, errors.New("write policy binding")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: "human", ActorID: actorID,
		Action: "policy.binding.grant", ResourceType: "policy-binding", ResourceID: binding.ID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return PolicyBinding{}, fmt.Errorf("persist policy binding audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return PolicyBinding{}, errors.New("commit policy binding change")
	}
	return binding, nil
}

// RevokePolicyBinding revokes an existing scoped binding only after the actor
// is authorized to administer policies at that resource scope.
func (s *Store) RevokePolicyBinding(ctx context.Context, actorID, organizationID, bindingID, requestID string) error {
	if actorID == "" || !tenantIDPattern.MatchString(organizationID) ||
		!tenantIDPattern.MatchString(bindingID) || requestID == "" {
		return errors.New("invalid policy revocation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin policy revocation")
	}
	defer tx.Rollback(context.Background())
	var binding PolicyBinding
	err = tx.QueryRow(ctx, `SELECT binding_id, organization_id, principal_id, scope_type, scope_id, role, status, created_at
		FROM policy_bindings WHERE organization_id = $1 AND binding_id = $2 AND scope_type <> 'organization' FOR UPDATE`,
		organizationID, bindingID).Scan(&binding.ID, &binding.OrganizationID, &binding.PrincipalID,
		&binding.ScopeType, &binding.ScopeID, &binding.Role, &binding.Status, &binding.CreatedAt)
	if err != nil || binding.Status != "active" {
		return errors.New("policy binding is unavailable")
	}
	allowed, err := authorizeUsing(ctx, tx, actorID, organizationID, authorization.ScopeType(binding.ScopeType), binding.ScopeID, authorization.ManagePolicy)
	if err != nil || !allowed {
		return errors.New("policy binding change is not authorized")
	}
	if _, err := tx.Exec(ctx, `UPDATE policy_bindings SET status = 'revoked' WHERE organization_id = $1 AND binding_id = $2`, organizationID, bindingID); err != nil {
		return errors.New("revoke policy binding")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: organizationID, ActorType: "human", ActorID: actorID,
		Action: "policy.binding.revoke", ResourceType: "policy-binding", ResourceID: bindingID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist policy revocation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit policy revocation")
	}
	return nil
}

func validScopedPolicyScope(scope authorization.ScopeType) bool {
	return scope == authorization.Project || scope == authorization.Environment || scope == authorization.Secret
}

func (s *Store) AuthorizeSystem(ctx context.Context, principalID string, action authorization.Action) (bool, error) {
	if principalID == "" || action == "" || !authorization.Allows(authorization.SystemAdmin, action) {
		return false, nil
	}
	var allowed bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING (principal_id)
		WHERE b.principal_id = $1 AND b.role = 'system_admin' AND i.status = 'active' AND i.identity_type='human')`, principalID).Scan(&allowed)
	if err != nil {
		return false, errors.New("read system authorization")
	}
	return allowed, nil
}

func validTenantRole(role authorization.Role) bool {
	switch role {
	case authorization.Owner, authorization.Admin, authorization.Developer, authorization.SecretReader,
		authorization.Auditor, authorization.Operator, authorization.Machine:
		return true
	default:
		return false
	}
}

func validPolicyRole(role authorization.Role) bool {
	return validTenantRole(role) && role != authorization.Machine
}
