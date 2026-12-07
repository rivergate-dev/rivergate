//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestProjectKeyRotationRewrapsHistoricalDEKs(t *testing.T) {
	if os.Getenv("RIVERGATE_INTEGRATION") != "1" {
		t.Skip("set RIVERGATE_INTEGRATION=1 to run database integration tests")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		t.Fatal("create PostgreSQL pool")
	}
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(nonce[:])
	orgID, projectID, environmentID := "rotation-"+suffix, "project-"+suffix, "env-"+suffix
	secretID, versionID := "secret-"+suffix, "version-"+suffix
	requestPrefix := "rotation-" + suffix
	if _, err := db.Exec(ctx, `INSERT INTO organizations (organization_id, slug, display_name) VALUES ($1,$1,$1)`, orgID); err != nil {
		t.Fatalf("create integration organization: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO projects (organization_id, project_id, slug, display_name) VALUES ($1,$2,$2,$2)`, orgID, projectID); err != nil {
		t.Fatalf("create integration project: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments (organization_id, project_id, environment_id, slug, display_name) VALUES ($1,$2,$3,$3,$3)`, orgID, projectID, environmentID); err != nil {
		t.Fatalf("create integration environment: %v", err)
	}
	cleanup := func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = db.Exec(cleanupCtx, `DELETE FROM key_hierarchy_rotation_jobs WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM project_key_rotation_jobs WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM secret_versions WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM secrets WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM environments WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM projects WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM key_records WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id IN (SELECT principal_id FROM identities WHERE issuer=$1)`, "https://rotation.integration.invalid/"+suffix)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE issuer=$1`, "https://rotation.integration.invalid/"+suffix)
	}
	t.Cleanup(cleanup)

	rootDir := filepath.Join(t.TempDir(), "root-keys")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := keyprovider.GenerateRootVersion(rootDir, 1, true); err != nil {
		t.Fatalf("generate integration root key: %v", err)
	}
	root, err := keyprovider.LoadLocalKeyring(rootDir)
	if err != nil {
		t.Fatalf("load integration root key: %v", err)
	}
	defer root.Close()
	auditStore, err := audit.NewPostgresStore(db)
	if err != nil {
		t.Fatal(err)
	}
	identityStore, err := identity.NewStore(db, auditStore)
	if err != nil {
		t.Fatal(err)
	}
	user, _, _, err := identityStore.CreateSession(ctx, identity.Identity{
		Issuer: "https://rotation.integration.invalid/" + suffix, Subject: "subject-" + suffix,
		Email: "rotation@example.invalid", EmailVerified: true, Name: "Rotation Test",
	}, requestPrefix+"-login")
	if err != nil {
		t.Fatalf("create integration principal: %v", err)
	}
	keys, err := keymanagement.NewService(db, root, auditStore)
	if err != nil {
		t.Fatal(err)
	}
	actor := keymanagement.Actor{Type: "human", ID: user.PrincipalID, RequestID: requestPrefix + "-org-key"}
	if _, err := keys.CreateOrganizationKEK(ctx, orgID, actor); err != nil {
		t.Fatalf("create organization KEK: %v", err)
	}
	actor.RequestID = requestPrefix + "-project-key"
	oldRef, err := keys.CreateProjectKey(ctx, orgID, projectID, actor)
	if err != nil {
		t.Fatalf("create project key: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO secrets (organization_id, project_id, environment_id, secret_id, name, secret_type, created_by)
		VALUES ($1,$2,$3,$4,'rotation-check','generic',$5)`, orgID, projectID, environmentID, secretID, user.PrincipalID); err != nil {
		t.Fatalf("create integration secret metadata: %v", err)
	}
	resource := cryptography.ResourceContext{OrganizationID: orgID, ProjectID: projectID,
		EnvironmentID: environmentID, SecretID: secretID, VersionID: versionID,
		FormatVersion: cryptography.EnvelopeFormatVersion}
	var envelope cryptography.Envelope
	if err := keys.WithProjectKey(ctx, orgID, projectID, func(key []byte, ref keymanagement.Reference) error {
		var encryptErr error
		envelope, encryptErr = cryptography.Encrypt([]byte("integration-only-secret"), resource, key, ref.ID, ref.Version)
		return encryptErr
	}); err != nil {
		t.Fatalf("encrypt integration secret version: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO secret_versions (organization_id, project_id, environment_id, secret_id,
		version_number, version_id, envelope_format, aad_version, algorithm, project_key_id, project_key_version,
		dek_id, dek_version, nonce, ciphertext, wrapped_dek, created_by)
		VALUES ($1,$2,$3,$4,1,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		orgID, projectID, environmentID, secretID, versionID, envelope.FormatVersion, envelope.AADVersion,
		envelope.Algorithm, envelope.ProjectKeyID, envelope.ProjectKeyVersion, envelope.DEKID, envelope.DEKVersion,
		envelope.Nonce, envelope.Ciphertext, envelope.WrappedDEK, user.PrincipalID); err != nil {
		t.Fatalf("persist integration secret version: %v", err)
	}
	if _, err := db.Exec(ctx, `UPDATE secrets SET current_version_number=1 WHERE organization_id=$1 AND project_id=$2 AND environment_id=$3 AND secret_id=$4`, orgID, projectID, environmentID, secretID); err != nil {
		t.Fatalf("set current integration secret version: %v", err)
	}

	actor.RequestID = requestPrefix + "-rotation-start"
	job, err := keys.StartProjectKeyRotation(ctx, orgID, projectID, actor)
	if err != nil {
		t.Fatalf("start project key rotation: %v", err)
	}
	if job.Total != 1 || job.Status != "running" || job.FromKeyID != oldRef.ID {
		t.Fatalf("unexpected rotation job state: %#v", job)
	}
	for {
		job, err = keys.GetProjectKeyRotation(ctx, orgID, projectID, job.ID)
		if err != nil {
			t.Fatalf("read project key rotation status: %v", err)
		}
		if job.Status == "completed" {
			break
		}
		worked, err := keys.ProcessProjectKeyRotationBatchForJob(ctx, orgID, projectID, job.ID)
		if err != nil {
			t.Fatalf("process project key rotation batch: worked=%v err=%v", worked, err)
		}
		if !worked {
			select {
			case <-ctx.Done():
				t.Fatalf("project key rotation did not complete before timeout: %#v", job)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if job.Processed != 1 {
		t.Fatalf("unexpected project key rotation progress: %#v", job)
	}

	var projectKeyID, algorithm string
	var projectKeyVersion, dekVersion int32
	var formatVersion, aadVersion int16
	if err := db.QueryRow(ctx, `SELECT project_key_id, project_key_version, dek_id, dek_version,
		envelope_format, aad_version, algorithm, nonce, ciphertext, wrapped_dek
		FROM secret_versions WHERE organization_id=$1 AND project_id=$2 AND version_id=$3`, orgID, projectID, versionID).
		Scan(&projectKeyID, &projectKeyVersion, &envelope.DEKID, &dekVersion, &formatVersion, &aadVersion,
			&algorithm, &envelope.Nonce, &envelope.Ciphertext, &envelope.WrappedDEK); err != nil {
		t.Fatalf("read rewrapped secret version: %v", err)
	}
	newRef := keymanagement.Reference{ID: projectKeyID, Version: uint32(projectKeyVersion)}
	envelope.ProjectKeyID, envelope.ProjectKeyVersion = projectKeyID, uint32(projectKeyVersion)
	envelope.DEKVersion, envelope.FormatVersion, envelope.AADVersion = uint32(dekVersion), uint16(formatVersion), uint16(aadVersion)
	envelope.Algorithm = algorithm
	var plaintext []byte
	if err := keys.WithProjectKeyVersion(ctx, orgID, projectID, newRef, func(projectKey []byte, _ keymanagement.Reference) error {
		var decryptErr error
		plaintext, decryptErr = cryptography.Decrypt(envelope, resource, projectKey, newRef.ID, newRef.Version)
		return decryptErr
	}); err != nil {
		t.Fatalf("decrypt version after key rotation: %v", err)
	}
	if string(plaintext) != "integration-only-secret" {
		t.Fatal("secret plaintext changed during project key rotation")
	}
	clear(plaintext)
	actor.RequestID = requestPrefix + "-organization-rotation-start"
	organizationJob, err := keys.StartOrganizationKEKRotation(ctx, orgID, actor)
	if err != nil {
		t.Fatalf("start organization KEK rotation: %v", err)
	}
	for organizationJob.Status != "completed" {
		worked, err := keys.ProcessKeyHierarchyRotationBatch(ctx)
		if err != nil {
			t.Fatalf("process organization KEK rotation batch: worked=%v err=%v", worked, err)
		}
		organizationJob, err = keys.GetHierarchyRotation(ctx, "organization", orgID, organizationJob.ID)
		if err != nil {
			t.Fatalf("read organization KEK rotation status: %v", err)
		}
		if !worked && organizationJob.Status != "completed" {
			select {
			case <-ctx.Done():
				t.Fatalf("organization KEK rotation did not complete: %#v", organizationJob)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if organizationJob.Processed == 0 {
		t.Fatal("organization rotation did not rewrap the project key")
	}
	if err := keys.WithProjectKeyVersion(ctx, orgID, projectID, newRef, func(projectKey []byte, _ keymanagement.Reference) error {
		var decryptErr error
		plaintext, decryptErr = cryptography.Decrypt(envelope, resource, projectKey, newRef.ID, newRef.Version)
		return decryptErr
	}); err != nil {
		t.Fatalf("decrypt historical version after organization KEK rotation: %v", err)
	}
	if string(plaintext) != "integration-only-secret" {
		t.Fatal("organization KEK rotation changed secret plaintext")
	}
	clear(plaintext)
	if err := auditStore.VerifyOrganization(ctx, orgID); err != nil {
		t.Fatalf("verify rotation audit chain: %v", err)
	}
}
