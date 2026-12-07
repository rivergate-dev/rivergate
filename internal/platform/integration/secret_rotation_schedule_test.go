//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/secrets"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestSecretRotationScheduleCreatesOneAuditedReplacementRequest(t *testing.T) {
	if os.Getenv("RIVERGATE_INTEGRATION") != "1" {
		t.Skip("set RIVERGATE_INTEGRATION=1 to run database integration tests")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
	identityStore, err := identity.NewStore(db, auditStore)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(nonce[:])
	orgID := "rotation-schedule-" + suffix
	projectID, environmentID, secretID := "project-"+suffix, "environment-"+suffix, "secret-"+suffix
	principal, _, _, err := identityStore.CreateSession(ctx, identity.Identity{
		Issuer:  "https://rotation-schedule.integration.invalid/" + suffix,
		Subject: "subject-" + suffix, Email: "rotation@example.invalid", EmailVerified: true,
	}, "rotation-schedule-login-"+suffix)
	if err != nil {
		t.Fatalf("create integration principal: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = db.Exec(cleanupCtx, `DELETE FROM secret_rotation_requests WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM secret_rotation_policies WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM secrets WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM environments WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM projects WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM organizations WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id=$1`, principal.PrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE principal_id=$1`, principal.PrincipalID)
	})
	if _, err := db.Exec(ctx, `INSERT INTO organizations (organization_id,slug,display_name) VALUES ($1,$1,$1)`, orgID); err != nil {
		t.Fatalf("create integration organization: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO projects (organization_id,project_id,slug,display_name) VALUES ($1,$2,$2,$2)`, orgID, projectID); err != nil {
		t.Fatalf("create integration project: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments (organization_id,project_id,environment_id,slug,display_name) VALUES ($1,$2,$3,$3,$3)`, orgID, projectID, environmentID); err != nil {
		t.Fatalf("create integration environment: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO secrets (organization_id,project_id,environment_id,secret_id,name,secret_type,created_by)
		VALUES ($1,$2,$3,$4,'rotation-check','generic',$5)`, orgID, projectID, environmentID, secretID, principal.PrincipalID); err != nil {
		t.Fatalf("create integration secret: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO secret_rotation_policies
		(organization_id,project_id,environment_id,secret_id,interval_seconds,next_rotation_at,enabled,created_by)
		VALUES ($1,$2,$3,$4,3600,now()-interval '1 second',TRUE,$5)`,
		orgID, projectID, environmentID, secretID, principal.PrincipalID); err != nil {
		t.Fatalf("create due integration rotation policy: %v", err)
	}

	worked, err := secrets.ProcessDueSecretRotations(ctx, db, auditStore)
	if err != nil || !worked {
		t.Fatalf("process due rotation policy: worked=%v err=%v", worked, err)
	}
	var pending, dueEvents int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM secret_rotation_requests
		WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4 AND status='pending'`,
		orgID, projectID, environmentID, secretID).Scan(&pending); err != nil {
		t.Fatalf("count pending replacement requests: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1
		AND action='secret.rotation.due' AND resource_type='secret-rotation-request'`, orgID).Scan(&dueEvents); err != nil {
		t.Fatalf("count due rotation audit events: %v", err)
	}
	if pending != 1 || dueEvents != 1 {
		t.Fatalf("expected one pending request and one due audit event; got pending=%d audit=%d", pending, dueEvents)
	}

	worked, err = secrets.ProcessDueSecretRotations(ctx, db, auditStore)
	if err != nil || worked {
		t.Fatalf("repeat scheduler pass should be idle: worked=%v err=%v", worked, err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM secret_rotation_requests
		WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4 AND status='pending'`,
		orgID, projectID, environmentID, secretID).Scan(&pending); err != nil {
		t.Fatalf("recount pending replacement requests: %v", err)
	}
	if pending != 1 {
		t.Fatalf("repeated scheduler pass duplicated the pending request: count=%d", pending)
	}
	if err := auditStore.VerifyOrganization(ctx, orgID); err != nil {
		t.Fatalf("verify scheduled rotation audit chain: %v", err)
	}
}
