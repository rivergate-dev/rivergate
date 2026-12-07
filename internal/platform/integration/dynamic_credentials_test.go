//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

type memoryCredentialProvider struct {
	mu        sync.Mutex
	passwords map[string][]byte
}

func (p *memoryCredentialProvider) ValidateTarget(context.Context) error { return nil }
func (p *memoryCredentialProvider) Target() dynamiccredentials.Target {
	return dynamiccredentials.Target{Host: "127.0.0.1", Port: 5432, Database: "integration"}
}
func (p *memoryCredentialProvider) Issue(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	if err := dynamiccredentials.ValidateIssueRequest(request, time.Now()); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.passwords == nil {
		p.passwords = make(map[string][]byte)
	}
	clear(p.passwords[request.LeaseID])
	p.passwords[request.LeaseID] = append([]byte(nil), request.Password...)
	return nil
}
func (p *memoryCredentialProvider) Renew(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	return p.Issue(ctx, request)
}
func (p *memoryCredentialProvider) Revoke(_ context.Context, leaseID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.passwords[leaseID])
	delete(p.passwords, leaseID)
	return nil
}
func (p *memoryCredentialProvider) matches(leaseID string, password []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.passwords[leaseID]) == string(password) && len(password) > 0
}
func (p *memoryCredentialProvider) active(leaseID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.passwords[leaseID]) > 0
}

func TestDynamicCredentialLeaseLifecycleAndExpiry(t *testing.T) {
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
	defer db.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(nonce[:])
	orgID, projectID := "dynamic-"+suffix, "project-"+suffix
	issuer := "https://dynamic.integration.invalid/" + suffix
	if _, err := db.Exec(ctx, `INSERT INTO organizations (organization_id,slug,display_name) VALUES ($1,$1,$1)`, orgID); err != nil {
		t.Fatalf("create integration organization: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO projects (organization_id,project_id,slug,display_name) VALUES ($1,$2,$2,$2)`, orgID, projectID); err != nil {
		t.Fatalf("create integration project: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = db.Exec(cleanupCtx, `DELETE FROM key_hierarchy_rotation_jobs WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM dynamic_credential_operations WHERE lease_id IN (SELECT lease_id FROM dynamic_secret_leases WHERE organization_id=$1)`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM dynamic_secret_leases WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM dynamic_credential_providers WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM key_records WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id IN (SELECT principal_id FROM identities WHERE issuer=$1)`, issuer)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE issuer=$1`, issuer)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM projects WHERE organization_id=$1`, orgID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM organizations WHERE organization_id=$1`, orgID)
	})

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
	user, _, _, err := identityStore.CreateSession(ctx, identity.Identity{Issuer: issuer, Subject: "subject-" + suffix,
		Email: "dynamic@example.invalid", EmailVerified: true, Name: "Dynamic Test"}, "dynamic-login-"+suffix)
	if err != nil {
		t.Fatalf("create integration principal: %v", err)
	}
	keys, err := keymanagement.NewService(db, root, auditStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.CreateOrganizationKEK(ctx, orgID, keymanagement.Actor{Type: "human", ID: user.PrincipalID,
		RequestID: "dynamic-org-key-" + suffix}); err != nil {
		t.Fatalf("create organization KEK: %v", err)
	}
	provider := &memoryCredentialProvider{}
	providerDSN := "postgres://integration:secret@127.0.0.1:5432/integration?sslmode=disable"
	var factoryDSNs []string
	dynamicService, err := dynamiccredentials.NewService(db, keys, auditStore,
		func(config dynamiccredentials.ProviderConfig) (dynamiccredentials.Provider, error) {
			factoryDSNs = append(factoryDSNs, config.DSN)
			return provider, nil
		}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := dynamicService.RegisterPostgresProvider(ctx, orgID, projectID, user.PrincipalID,
		"dynamic-provider-"+suffix, providerDSN)
	if err != nil {
		t.Fatalf("register integration provider: %v", err)
	}
	var encryptedConfig, wrappedConfigKey []byte
	if err := db.QueryRow(ctx, `SELECT encrypted_config,wrapped_data_key FROM dynamic_credential_providers WHERE provider_id=$1`,
		registered.ID).Scan(&encryptedConfig, &wrappedConfigKey); err != nil {
		t.Fatalf("read stored provider configuration: %v", err)
	}
	if bytes.Equal(encryptedConfig, []byte(providerDSN)) || len(wrappedConfigKey) == 0 {
		t.Fatal("provider DSN was not stored as organization-KEK-wrapped ciphertext")
	}
	var passwordColumns int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema()
		AND table_name='dynamic_secret_leases' AND column_name ILIKE '%password%'`).Scan(&passwordColumns); err != nil || passwordColumns != 0 {
		t.Fatalf("dynamic lease schema stores password columns: count=%d err=%v", passwordColumns, err)
	}

	issued, err := dynamicService.IssueLease(ctx, orgID, projectID, registered.ID, user.PrincipalID,
		"dynamic-issue-"+suffix, "issue-idempotency-"+suffix, 0)
	if err != nil {
		t.Fatalf("issue dynamic credential: %v", err)
	}
	if len(factoryDSNs) < 2 || factoryDSNs[1] != providerDSN {
		t.Fatal("provider DSN did not decrypt from organization-KEK-wrapped configuration")
	}
	defer clear(issued.Password)
	if issued.Lease.Status != "active" || time.Until(issued.ExpiresAt) < 59*time.Minute || !provider.matches(issued.Lease.ID, issued.Password) {
		t.Fatalf("issued lease did not become active with one-hour password: %#v", issued.Lease)
	}
	if _, err := dynamicService.IssueLease(ctx, orgID, projectID, registered.ID, user.PrincipalID,
		"dynamic-replay-"+suffix, "issue-idempotency-"+suffix, 0); !errors.Is(err, dynamiccredentials.ErrIdempotencyReplay) {
		t.Fatalf("expected issue replay rejection, got %v", err)
	}

	renewed, err := dynamicService.RenewLease(ctx, orgID, projectID, issued.Lease.ID, user.PrincipalID,
		"dynamic-renew-"+suffix, "renew-idempotency-"+suffix, time.Hour)
	if err != nil {
		t.Fatalf("renew dynamic credential: %v", err)
	}
	defer clear(renewed.Password)
	if string(issued.Password) == string(renewed.Password) || !provider.matches(issued.Lease.ID, renewed.Password) {
		t.Fatal("renewal did not replace the password")
	}
	revoked, err := dynamicService.RevokeLease(ctx, orgID, projectID, issued.Lease.ID, user.PrincipalID,
		"dynamic-revoke-"+suffix, "revoke-idempotency-"+suffix)
	if err != nil || revoked.Status != "revoked" || provider.active(issued.Lease.ID) {
		t.Fatalf("revoke failed or left target active: status=%s err=%v", revoked.Status, err)
	}
	if _, err := dynamicService.RevokeLease(ctx, orgID, projectID, issued.Lease.ID, user.PrincipalID,
		"dynamic-revoke-replay-"+suffix, "revoke-idempotency-"+suffix); err != nil {
		t.Fatalf("idempotent revoke replay did not return completed lease: %v", err)
	}

	shortLease, err := dynamicService.IssueLease(ctx, orgID, projectID, registered.ID, user.PrincipalID,
		"dynamic-expiry-"+suffix, "expiry-idempotency-"+suffix, time.Minute)
	if err != nil {
		t.Fatalf("issue expiring dynamic credential: %v", err)
	}
	defer clear(shortLease.Password)
	if _, err := db.Exec(ctx, `UPDATE dynamic_secret_leases SET expires_at=now()-interval '1 second'
		WHERE lease_id=$1`, shortLease.Lease.ID); err != nil {
		t.Fatalf("expire integration lease: %v", err)
	}
	worked, err := dynamicService.ProcessDueLeaseRevocation(ctx)
	if err != nil || !worked || provider.active(shortLease.Lease.ID) {
		t.Fatalf("lease expiry worker did not revoke target: worked=%v err=%v", worked, err)
	}
	metadata, err := dynamicService.GetLease(ctx, orgID, projectID, shortLease.Lease.ID)
	if err != nil || metadata.Status != "expired" {
		t.Fatalf("lease expiry status mismatch: status=%s err=%v", metadata.Status, err)
	}
	if err := auditStore.VerifyOrganization(ctx, orgID); err != nil {
		t.Fatalf("verify dynamic credential audit chain: %v", err)
	}
}
