//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestOIDCSessionsAndTenantAuthorization(t *testing.T) {
	if os.Getenv("RIVERGATE_INTEGRATION") != "1" {
		t.Skip("set RIVERGATE_INTEGRATION=1 to run database integration tests")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		t.Fatal("create PostgreSQL pool")
	}
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	auditStore, err := audit.NewPostgresStore(db)
	if err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(db, auditStore)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(nonce[:])
	first, _, _, err := store.CreateSession(ctx, identity.Identity{
		Issuer: "https://idp.integration.invalid/" + suffix, Subject: "subject-admin-" + suffix,
		Email: "admin@example.invalid", EmailVerified: true, Name: "Integration Admin",
	}, "identity-login-admin-"+suffix)
	if err != nil {
		t.Fatalf("create first OIDC session: %v", err)
	}
	org := "tenant-" + suffix
	secondPrincipalID := ""
	machinePrincipalID := "machine-" + suffix
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = db.Exec(cleanupCtx, `DELETE FROM policy_bindings WHERE organization_id = $1`, org)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM organization_memberships WHERE organization_id = $1`, org)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM organizations WHERE organization_id = $1`, org)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM system_role_bindings WHERE principal_id = $1 AND granted_by = 'integration-fixture'`, first.PrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id = $1`, secondPrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id = $1`, first.PrincipalID)
		if secondPrincipalID != "" {
			_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE principal_id = $1`, secondPrincipalID)
		}
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE principal_id = $1`, machinePrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE principal_id = $1`, first.PrincipalID)
	})
	if _, err := db.Exec(ctx, `INSERT INTO system_role_bindings (principal_id, role, granted_by)
		VALUES ($1,'system_admin','integration-fixture')`, first.PrincipalID); err != nil {
		t.Fatalf("create isolated system administrator fixture: %v", err)
	}
	systemAdminID := first.PrincipalID
	if err := store.CreateOrganization(ctx, systemAdminID, org, "tenant-"+suffix, "Integration tenant", "identity-org-create-"+suffix); err != nil {
		t.Fatalf("create tenant and owner: %v", err)
	}
	second, _, _, err := store.CreateSession(ctx, identity.Identity{
		Issuer: "https://idp.integration.invalid/" + suffix, Subject: "subject-dev-" + suffix,
		Email: "dev@example.invalid", EmailVerified: true, Name: "Integration Developer",
	}, "identity-login-dev-"+suffix)
	if err != nil {
		t.Fatalf("create second OIDC session: %v", err)
	}
	secondPrincipalID = second.PrincipalID
	if err := store.GrantOrganizationRole(ctx, systemAdminID, second.PrincipalID, org,
		authorization.Developer, "identity-member-grant-"+suffix); err != nil {
		t.Fatalf("grant developer membership: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identities (principal_id,issuer,subject,identity_type)
		VALUES ($1,$2,$3,'machine')`, machinePrincipalID, "urn:rivergate:test:"+suffix, "machine-subject-"+suffix); err != nil {
		t.Fatalf("create machine principal fixture: %v", err)
	}
	if err := store.GrantOrganizationRole(ctx, systemAdminID, machinePrincipalID, org,
		authorization.Machine, "identity-machine-member-grant-"+suffix); err != nil {
		t.Fatalf("grant machine membership: %v", err)
	}
	allowed, err := store.Authorize(ctx, machinePrincipalID, org, authorization.Organization, org, authorization.ReadMetadata)
	if err != nil || allowed {
		t.Fatalf("machine membership alone must grant no policy access: allowed=%v err=%v", allowed, err)
	}
	var machineOrgBindings int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM policy_bindings
		WHERE organization_id=$1 AND principal_id=$2 AND scope_type='organization' AND status='active'`, org, machinePrincipalID).Scan(&machineOrgBindings); err != nil || machineOrgBindings != 0 {
		t.Fatalf("machine membership must not create an organization policy binding: count=%d err=%v", machineOrgBindings, err)
	}
	if err := store.GrantOrganizationRole(ctx, systemAdminID, machinePrincipalID, org,
		authorization.SecretReader, "identity-machine-broad-role-"+suffix); err == nil {
		t.Fatal("machine principal must reject a broad organization role")
	}
	allowed, err = store.Authorize(ctx, second.PrincipalID, org, authorization.Organization, org, authorization.ReadMetadata)
	if err != nil || !allowed {
		t.Fatalf("developer metadata access: allowed=%v err=%v", allowed, err)
	}
	allowed, err = store.Authorize(ctx, second.PrincipalID, org, authorization.Project, "project-"+suffix, authorization.ReadValue)
	if err != nil || allowed {
		t.Fatalf("developer secret-value access must default-deny: allowed=%v err=%v", allowed, err)
	}
	allowed, err = store.AuthorizeSystem(ctx, systemAdminID, authorization.ReadValue)
	if err != nil || allowed {
		t.Fatalf("system admin secret-value access must default-deny: allowed=%v err=%v", allowed, err)
	}
	if _, err := db.Exec(ctx, `UPDATE organizations SET status = 'suspended' WHERE organization_id = $1`, org); err != nil {
		t.Fatalf("suspend test organization: %v", err)
	}
	allowed, err = store.Authorize(ctx, second.PrincipalID, org, authorization.Organization, org, authorization.ReadMetadata)
	if err != nil || allowed {
		t.Fatalf("suspended organization authorization must default-deny: allowed=%v err=%v", allowed, err)
	}
	if err := auditStore.VerifyOrganization(ctx, identity.SystemOrganization); err != nil {
		t.Fatalf("verify system audit chain: %v", err)
	}
	if err := auditStore.VerifyOrganization(ctx, org); err != nil {
		t.Fatalf("verify tenant audit chain: %v", err)
	}
}
