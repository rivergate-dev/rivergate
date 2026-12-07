//go:build integration

package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestWorkloadTokenExchangeMappingAuditAndRevocation(t *testing.T) {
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
	store, err := NewStore(db, auditStore)
	if err != nil {
		t.Fatal(err)
	}

	var randomIDBytes [12]byte
	if _, err := rand.Read(randomIDBytes[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(randomIDBytes[:])
	admin, _, _, err := store.CreateSession(ctx, Identity{Issuer: "https://idp.integration.invalid/" + suffix,
		Subject: "workload-admin-" + suffix, Email: "workload-admin@example.invalid", EmailVerified: true,
		Name: "Workload Integration Administrator"}, "workload-login-"+suffix)
	if err != nil {
		t.Fatalf("create integration administrator: %v", err)
	}
	clusterID := "cluster-" + suffix
	mappingID := ""
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = db.Exec(cleanupCtx, `DELETE FROM workload_access_tokens WHERE mapping_id IN
			(SELECT mapping_id FROM workload_identity_mappings WHERE cluster_id=$1)`, clusterID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM workload_identity_mappings WHERE cluster_id=$1`, clusterID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM workload_clusters WHERE cluster_id=$1`, clusterID)
		if mappingID != "" {
			_, _ = db.Exec(cleanupCtx, `DELETE FROM workload_access_tokens WHERE mapping_id=$1`, mappingID)
		}
		_, _ = db.Exec(cleanupCtx, `DELETE FROM system_role_bindings WHERE principal_id=$1 AND granted_by='workload-integration-fixture'`, admin.PrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM auth_sessions WHERE principal_id=$1`, admin.PrincipalID)
		_, _ = db.Exec(cleanupCtx, `DELETE FROM identities WHERE principal_id=$1`, admin.PrincipalID)
	})
	if _, err := db.Exec(ctx, `INSERT INTO system_role_bindings (principal_id,role,granted_by)
		VALUES ($1,'system_admin','workload-integration-fixture')`, admin.PrincipalID); err != nil {
		t.Fatalf("grant fixture system administrator: %v", err)
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "workload-integration-key"
	keySet := jwksDocument{Keys: []jwk{{KeyID: keyID, KeyType: "RSA", Algorithm: "RS256", Use: "sig",
		Modulus:  base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
		Exponent: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())}}}
	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(keySet)
	}))
	t.Cleanup(jwksServer.Close)
	previousHTTPClient := jwksHTTPClient
	previousJWKSCache := workloadJWKSCache.entries
	jwksHTTPClient = jwksServer.Client()
	workloadJWKSCache.Lock()
	workloadJWKSCache.entries = make(map[string]jwksCacheEntry)
	workloadJWKSCache.Unlock()
	t.Cleanup(func() {
		jwksHTTPClient = previousHTTPClient
		workloadJWKSCache.Lock()
		workloadJWKSCache.entries = previousJWKSCache
		workloadJWKSCache.Unlock()
	})

	cluster, err := store.SaveWorkloadCluster(ctx, admin.PrincipalID, WorkloadCluster{ID: clusterID,
		Issuer: "https://issuer.integration.invalid/" + suffix, JWKSURL: jwksServer.URL, Audience: "rivergate"},
		"workload-cluster-save-"+suffix)
	if err != nil {
		t.Fatalf("save workload cluster trust: %v", err)
	}
	namespace := "payments-" + suffix
	serviceAccount := "rivergate-operator"
	serviceAccountUID := "uid-" + suffix
	mapping, err := store.SaveWorkloadMapping(ctx, admin.PrincipalID, cluster.ID, namespace, serviceAccount,
		serviceAccountUID, "workload-mapping-save-"+suffix)
	if err != nil {
		t.Fatalf("save ServiceAccount mapping: %v", err)
	}
	mappingID = mapping.ID

	now := time.Now().UTC()
	claims := map[string]any{
		"iss": cluster.Issuer,
		"sub": "system:serviceaccount:" + namespace + ":" + serviceAccount,
		"aud": []string{"rivergate"},
		"exp": now.Add(20 * time.Minute).Unix(),
		"nbf": now.Add(-time.Second).Unix(),
		"iat": now.Unix(),
		"kubernetes.io": map[string]any{"namespace": namespace,
			"serviceaccount": map[string]string{"name": serviceAccount, "uid": serviceAccountUID}},
	}
	projectedJWT := signTestWorkloadJWT(t, privateKey, keyID, claims)
	workloadToken, expiresAt, err := store.ExchangeWorkloadToken(ctx, cluster.ID, projectedJWT, "workload-exchange-"+suffix)
	if err != nil {
		t.Fatalf("exchange projected JWT: %v", err)
	}
	if !expiresAt.After(time.Now()) || expiresAt.After(time.Now().Add(workloadTokenTTL+time.Second)) {
		t.Fatalf("workload token has invalid expiry: %s", expiresAt)
	}
	session, err := store.LookupAPIToken(ctx, workloadToken)
	if err != nil || session.IdentityType != "machine" || session.PrincipalID != mapping.PrincipalID {
		t.Fatalf("exchanged token identity = %#v, err=%v", session, err)
	}
	var auditActorType, auditActorID string
	if err := db.QueryRow(ctx, `SELECT actor_type,actor_id FROM audit_events WHERE request_id=$1`,
		"workload-exchange-"+suffix).Scan(&auditActorType, &auditActorID); err != nil || auditActorType != "workload" || auditActorID != mapping.PrincipalID {
		t.Fatalf("workload exchange audit actor = %q/%q, err=%v", auditActorType, auditActorID, err)
	}

	claims["kubernetes.io"] = map[string]any{"namespace": namespace,
		"serviceaccount": map[string]string{"name": serviceAccount, "uid": "wrong-uid"}}
	if _, _, err := store.ExchangeWorkloadToken(ctx, cluster.ID, signTestWorkloadJWT(t, privateKey, keyID, claims),
		"workload-exchange-wrong-uid-"+suffix); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("mismatched ServiceAccount UID error = %v, want unauthenticated", err)
	}
	if err := store.SetWorkloadClusterStatus(ctx, admin.PrincipalID, cluster.ID, "disabled",
		"workload-cluster-disable-"+suffix); err != nil {
		t.Fatalf("disable workload cluster: %v", err)
	}
	if _, err := store.LookupAPIToken(ctx, workloadToken); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("token after cluster disable = %v, want unauthenticated", err)
	}
	var revoked bool
	if err := db.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM workload_access_tokens WHERE mapping_id=$1`, mapping.ID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("workload token revocation state = %v, err=%v", revoked, err)
	}
	if err := auditStore.VerifyOrganization(ctx, SystemOrganization); err != nil {
		t.Fatalf("verify workload lifecycle audit chain: %v", err)
	}
}
