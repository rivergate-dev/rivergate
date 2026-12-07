//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestAuditAppendChainAndSignedCheckpoint(t *testing.T) {
	if os.Getenv("RIVERGATE_INTEGRATION") != "1" {
		t.Skip("set RIVERGATE_INTEGRATION=1 to run database integration tests")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		t.Fatal("create PostgreSQL pool")
	}
	defer db.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	var token [12]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	org := "audit-integration-" + hex.EncodeToString(token[:])
	store, err := audit.NewPostgresStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO organizations (organization_id, slug, display_name)
		VALUES ($1,$1,$1) ON CONFLICT (organization_id) DO NOTHING`, org); err != nil {
		t.Fatalf("create test organization anchor: %v", err)
	}
	for sequence := 1; sequence <= 2; sequence++ {
		event := audit.Event{
			ID:           fmt.Sprintf("event-%s-%d", hex.EncodeToString(token[:]), sequence),
			Organization: org,
			ActorType:    "user",
			ActorID:      "integration-user",
			Action:       "secret.read",
			ResourceType: "secret-version",
			ResourceID:   fmt.Sprintf("version-%d", sequence),
			Outcome:      "success",
			RequestID:    fmt.Sprintf("request-%d", sequence),
			SourceIP:     net.ParseIP("192.0.2.44"),
			OccurredAt:   time.Now().UTC(),
		}
		if err := store.Append(ctx, event); err != nil {
			t.Fatalf("append event %d: %v", sequence, err)
		}
	}
	rootDir := filepath.Join(t.TempDir(), "root-keys")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := keyprovider.GenerateRootVersion(rootDir, 1, true); err != nil {
		t.Fatalf("generate test root key: %v", err)
	}
	rootKeys, err := keyprovider.LoadLocalKeyring(rootDir)
	if err != nil {
		t.Fatalf("load test root keyring: %v", err)
	}
	defer rootKeys.Close()
	keyService, err := keymanagement.NewService(db, rootKeys, store)
	if err != nil {
		t.Fatal(err)
	}
	actor := keymanagement.Actor{Type: "user", ID: "integration-user", RequestID: "key-create-org"}
	if _, err := keyService.CreateOrganizationKEK(ctx, org, actor); err != nil {
		t.Fatalf("create organization KEK: %v", err)
	}
	actor.RequestID = "key-create-project"
	projectRef, err := keyService.CreateProjectKey(ctx, org, "project-integration", actor)
	if err != nil {
		t.Fatalf("create project key: %v", err)
	}
	usedProjectKey := false
	if err := keyService.WithProjectKey(ctx, org, "project-integration", func(key []byte, ref keymanagement.Reference) error {
		usedProjectKey = true
		if len(key) != 32 || ref != projectRef {
			t.Fatalf("project key callback got reference %#v and %d key bytes", ref, len(key))
		}
		return nil
	}); err != nil {
		t.Fatalf("unwrap project key hierarchy: %v", err)
	}
	if !usedProjectKey {
		t.Fatal("project key callback was not invoked")
	}
	if err := store.VerifyOrganization(ctx, org); err != nil {
		t.Fatalf("verify appended chain: %v", err)
	}
	if _, err := db.Exec(ctx, `UPDATE audit_events SET action = 'tampered' WHERE organization_id = $1`, org); err == nil {
		t.Fatal("append-only trigger allowed an audit event update")
	}

	keyPath := cfg.AuditSigningKeyFile
	if keyPath == "" {
		keyPath = "../../../rivergate-deployment/.dev/secrets/audit_signing_key"
	}
	var signer *signing.Local
	if _, err := os.Stat(keyPath); err == nil {
		signer, err = signing.Load(keyPath)
		if err != nil {
			t.Fatalf("load configured audit signer: %v", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		signer = signing.New(private)
		if signer.KeyID() != signing.KeyIDForPublicKey(public) {
			t.Fatal("generated audit signer public key ID mismatch")
		}
	} else {
		t.Fatalf("stat configured audit signer: %v", err)
	}
	public := signer.PublicKey()
	checkpointStore, err := audit.NewCheckpointStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkpointStore.CheckpointPending(ctx, signer); err != nil {
		t.Fatalf("create signed checkpoint: %v", err)
	}
	var sequence int64
	var headHash, checkpointHead, canonical, signature []byte
	var keyID string
	if err := db.QueryRow(ctx, `SELECT last_sequence, last_hash FROM audit_heads WHERE organization_id = $1`, org).Scan(&sequence, &headHash); err != nil {
		t.Fatalf("read audit head: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT head_hash, signer_key_id, canonical_checkpoint, signature
		FROM audit_checkpoints WHERE organization_id = $1 AND sequence = $2`, org, sequence).
		Scan(&checkpointHead, &keyID, &canonical, &signature); err != nil {
		t.Fatalf("read signed checkpoint: %v", err)
	}
	if !equalBytes(headHash, checkpointHead) {
		t.Fatal("checkpoint head does not match audit chain head")
	}
	if err := signing.Verify(public, keyID, canonical, signature); err != nil {
		t.Fatalf("verify checkpoint signature: %v", err)
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
