package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/tenancy"
)

const (
	workloadTokenPrefix = "rg_wat_"
	workloadTokenTTL    = 5 * time.Minute
)

type WorkloadCluster struct {
	ID        string    `json:"cluster_id"`
	Issuer    string    `json:"issuer"`
	JWKSURL   string    `json:"jwks_url"`
	Audience  string    `json:"audience"`
	Version   int       `json:"-"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type WorkloadMapping struct {
	ID                 string    `json:"mapping_id"`
	ClusterID          string    `json:"cluster_id"`
	Namespace          string    `json:"namespace"`
	ServiceAccountName string    `json:"service_account_name"`
	ServiceAccountUID  string    `json:"service_account_uid"`
	PrincipalID        string    `json:"principal_id"`
	Status             string    `json:"status"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func validateWorkloadCluster(input WorkloadCluster) error {
	if !tenancy.ValidIdentifier(input.ID) || len(input.Audience) == 0 || len(input.Audience) > 512 ||
		strings.IndexFunc(input.Audience, unicode.IsControl) >= 0 {
		return errors.New("invalid workload cluster configuration")
	}
	for _, raw := range []string{input.Issuer, input.JWKSURL} {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("workload issuer and JWKS URL must be absolute HTTPS URLs")
		}
	}
	if len(input.Issuer) > 2048 || len(input.JWKSURL) > 2048 {
		return errors.New("invalid workload cluster configuration")
	}
	return nil
}

func (s *Store) SaveWorkloadCluster(ctx context.Context, actorID string, input WorkloadCluster, requestID string) (WorkloadCluster, error) {
	if actorID == "" || requestID == "" || validateWorkloadCluster(input) != nil {
		return WorkloadCluster{}, errors.New("invalid workload cluster configuration")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return WorkloadCluster{}, errors.New("begin workload trust update")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return WorkloadCluster{}, errors.New("workload trust update is not authorized")
	}
	var result WorkloadCluster
	err = tx.QueryRow(ctx, `INSERT INTO workload_clusters (cluster_id,issuer,jwks_url,audience,configured_by)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT(cluster_id) DO UPDATE SET issuer=EXCLUDED.issuer,
		jwks_url=EXCLUDED.jwks_url,audience=EXCLUDED.audience,status='active',
		config_version=workload_clusters.config_version+1,updated_at=now()
		RETURNING cluster_id,issuer,jwks_url,audience,status,created_at,updated_at`, input.ID, input.Issuer,
		input.JWKSURL, input.Audience, actorID).Scan(&result.ID, &result.Issuer, &result.JWKSURL, &result.Audience,
		&result.Status, &result.CreatedAt, &result.UpdatedAt)
	if err != nil {
		return WorkloadCluster{}, errors.New("save workload trust configuration")
	}
	if _, err := tx.Exec(ctx, `UPDATE workload_access_tokens SET revoked_at=now() WHERE revoked_at IS NULL
		AND mapping_id IN (SELECT mapping_id FROM workload_identity_mappings WHERE cluster_id=$1)`, result.ID); err != nil {
		return WorkloadCluster{}, errors.New("revoke workload tokens after trust change")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.cluster.configure", ResourceType: "workload-cluster", ResourceID: result.ID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return WorkloadCluster{}, fmt.Errorf("persist workload trust audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return WorkloadCluster{}, errors.New("commit workload trust configuration")
	}
	return result, nil
}

func (s *Store) ListWorkloadClusters(ctx context.Context, actorID, requestID string) ([]WorkloadCluster, error) {
	if actorID == "" || requestID == "" {
		return nil, errors.New("invalid workload trust listing request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, errors.New("begin workload trust listing")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return nil, errors.New("workload trust listing is not authorized")
	}
	rows, err := tx.Query(ctx, `SELECT cluster_id,issuer,jwks_url,audience,status,created_at,updated_at
		FROM workload_clusters ORDER BY cluster_id LIMIT 256`)
	if err != nil {
		return nil, errors.New("list workload cluster trust")
	}
	defer rows.Close()
	items := make([]WorkloadCluster, 0)
	for rows.Next() {
		var item WorkloadCluster
		if rows.Scan(&item.ID, &item.Issuer, &item.JWKSURL, &item.Audience, &item.Status, &item.CreatedAt, &item.UpdatedAt) != nil {
			return nil, errors.New("read workload cluster trust")
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, errors.New("read workload cluster trust")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.cluster.list", ResourceType: "workload-clusters", ResourceID: "all",
		Outcome: "success", RequestID: requestID}); err != nil {
		return nil, fmt.Errorf("persist workload trust listing audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, errors.New("commit workload trust listing")
	}
	return items, nil
}

func (s *Store) SetWorkloadClusterStatus(ctx context.Context, actorID, clusterID, status, requestID string) error {
	if actorID == "" || !tenancy.ValidIdentifier(clusterID) || requestID == "" || (status != "active" && status != "disabled") {
		return errors.New("invalid workload cluster status request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin workload cluster status change")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return errors.New("workload cluster status change is not authorized")
	}
	result, err := tx.Exec(ctx, `UPDATE workload_clusters SET status=$1,updated_at=now() WHERE cluster_id=$2`, status, clusterID)
	if err != nil || result.RowsAffected() != 1 {
		return errors.New("workload cluster is unavailable")
	}
	if status == "disabled" {
		if _, err := tx.Exec(ctx, `UPDATE workload_access_tokens SET revoked_at=now() WHERE revoked_at IS NULL
			AND mapping_id IN (SELECT mapping_id FROM workload_identity_mappings WHERE cluster_id=$1)`, clusterID); err != nil {
			return errors.New("revoke workload tokens")
		}
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.cluster.status", ResourceType: "workload-cluster", ResourceID: clusterID,
		Outcome: status, RequestID: requestID}); err != nil {
		return fmt.Errorf("persist workload cluster status audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit workload cluster status change")
	}
	return nil
}

func (s *Store) SaveWorkloadMapping(ctx context.Context, actorID, clusterID, namespace, serviceAccount, uid, requestID string) (WorkloadMapping, error) {
	if actorID == "" || !tenancy.ValidIdentifier(clusterID) || !dnsSubdomain(namespace) || !dnsSubdomain(serviceAccount) ||
		len(uid) < 1 || len(uid) > 256 || strings.IndexFunc(uid, unicode.IsControl) >= 0 || requestID == "" {
		return WorkloadMapping{}, errors.New("invalid workload identity mapping")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return WorkloadMapping{}, errors.New("begin workload identity mapping")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return WorkloadMapping{}, errors.New("workload identity mapping is not authorized")
	}
	var clusterActive bool
	if err := tx.QueryRow(ctx, `SELECT status='active' FROM workload_clusters WHERE cluster_id=$1 FOR SHARE`, clusterID).Scan(&clusterActive); err != nil || !clusterActive {
		return WorkloadMapping{}, errors.New("workload cluster is unavailable")
	}
	issuer := "urn:rivergate:kubernetes:" + clusterID
	subject := "namespace:" + namespace + ":serviceaccount:" + serviceAccount + ":uid:" + uid
	principalID, err := randomID()
	if err != nil {
		return WorkloadMapping{}, errors.New("generate workload principal identifier")
	}
	err = tx.QueryRow(ctx, `INSERT INTO identities (principal_id,issuer,subject,email,display_name,identity_type)
		VALUES ($1,$2,$3,'',$4,'machine') ON CONFLICT (issuer,subject) DO UPDATE SET status='active',updated_at=now()
		WHERE identities.identity_type='machine' RETURNING principal_id`, principalID, issuer, subject,
		"Kubernetes "+namespace+"/"+serviceAccount).Scan(&principalID)
	if err != nil {
		return WorkloadMapping{}, errors.New("create machine principal")
	}
	mappingID, err := randomID()
	if err != nil {
		return WorkloadMapping{}, errors.New("generate workload mapping identifier")
	}
	var mapping WorkloadMapping
	err = tx.QueryRow(ctx, `INSERT INTO workload_identity_mappings
		(mapping_id,cluster_id,namespace,service_account_name,service_account_uid,principal_id)
		VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (cluster_id,namespace,service_account_uid) DO UPDATE
		SET service_account_name=EXCLUDED.service_account_name,principal_id=EXCLUDED.principal_id,status='active',updated_at=now()
		RETURNING mapping_id,cluster_id,namespace,service_account_name,service_account_uid,principal_id,status,created_at,updated_at`,
		mappingID, clusterID, namespace, serviceAccount, uid, principalID).Scan(&mapping.ID, &mapping.ClusterID, &mapping.Namespace,
		&mapping.ServiceAccountName, &mapping.ServiceAccountUID, &mapping.PrincipalID, &mapping.Status, &mapping.CreatedAt, &mapping.UpdatedAt)
	if err != nil {
		return WorkloadMapping{}, errors.New("save workload identity mapping")
	}
	if _, err := tx.Exec(ctx, `UPDATE workload_access_tokens SET revoked_at=now()
		WHERE mapping_id=$1 AND revoked_at IS NULL`, mapping.ID); err != nil {
		return WorkloadMapping{}, errors.New("revoke workload tokens after mapping change")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.mapping.create", ResourceType: "workload-mapping", ResourceID: mapping.ID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return WorkloadMapping{}, fmt.Errorf("persist workload mapping audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return WorkloadMapping{}, errors.New("commit workload identity mapping")
	}
	return mapping, nil
}

func dnsSubdomain(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func (s *Store) DisableWorkloadMapping(ctx context.Context, actorID, clusterID, mappingID, requestID string) error {
	if actorID == "" || !tenancy.ValidIdentifier(clusterID) || !tenancy.ValidIdentifier(mappingID) || requestID == "" {
		return errors.New("invalid workload mapping status request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin workload mapping disable")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return errors.New("workload mapping disable is not authorized")
	}
	var principalID string
	err = tx.QueryRow(ctx, `UPDATE workload_identity_mappings SET status='disabled',updated_at=now()
		WHERE cluster_id=$1 AND mapping_id=$2 RETURNING principal_id`, clusterID, mappingID).Scan(&principalID)
	if err != nil {
		return errors.New("workload mapping is unavailable")
	}
	if _, err := tx.Exec(ctx, `UPDATE identities SET status='disabled',updated_at=now() WHERE principal_id=$1 AND identity_type='machine'`, principalID); err != nil {
		return errors.New("disable machine principal")
	}
	if _, err := tx.Exec(ctx, `UPDATE workload_access_tokens SET revoked_at=now() WHERE mapping_id=$1 AND revoked_at IS NULL`, mappingID); err != nil {
		return errors.New("revoke workload access tokens")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.mapping.disable", ResourceType: "workload-mapping", ResourceID: mappingID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return fmt.Errorf("persist workload mapping audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit workload mapping disable")
	}
	return nil
}

func (s *Store) ListWorkloadMappings(ctx context.Context, actorID, clusterID, requestID string) ([]WorkloadMapping, error) {
	if actorID == "" || !tenancy.ValidIdentifier(clusterID) || requestID == "" {
		return nil, errors.New("invalid workload mapping listing request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, errors.New("begin workload mapping listing")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&admin); err != nil || !admin {
		return nil, errors.New("workload mapping listing is not authorized")
	}
	rows, err := tx.Query(ctx, `SELECT mapping_id,cluster_id,namespace,service_account_name,service_account_uid,
		principal_id,status,created_at,updated_at FROM workload_identity_mappings WHERE cluster_id=$1
		ORDER BY namespace,service_account_name,mapping_id LIMIT 1000`, clusterID)
	if err != nil {
		return nil, errors.New("list workload mappings")
	}
	defer rows.Close()
	items := make([]WorkloadMapping, 0)
	for rows.Next() {
		var item WorkloadMapping
		if rows.Scan(&item.ID, &item.ClusterID, &item.Namespace, &item.ServiceAccountName, &item.ServiceAccountUID,
			&item.PrincipalID, &item.Status, &item.CreatedAt, &item.UpdatedAt) != nil {
			return nil, errors.New("read workload mappings")
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, errors.New("read workload mappings")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "human",
		ActorID: actorID, Action: "workload.mapping.list", ResourceType: "workload-cluster", ResourceID: clusterID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return nil, fmt.Errorf("persist workload mapping listing audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, errors.New("commit workload mapping listing")
	}
	return items, nil
}

func (s *Store) ExchangeWorkloadToken(ctx context.Context, clusterID, jwt, requestID string) (string, time.Time, error) {
	if !tenancy.ValidIdentifier(clusterID) || requestID == "" {
		return "", time.Time{}, ErrUnauthenticated
	}
	var cluster WorkloadCluster
	err := s.pool.QueryRow(ctx, `SELECT cluster_id,issuer,jwks_url,audience,status,config_version FROM workload_clusters WHERE cluster_id=$1`,
		clusterID).Scan(&cluster.ID, &cluster.Issuer, &cluster.JWKSURL, &cluster.Audience, &cluster.Status, &cluster.Version)
	if err != nil {
		return "", time.Time{}, errors.New("read workload trust configuration")
	}
	if cluster.Status != "active" {
		return "", time.Time{}, ErrUnauthenticated
	}
	workload, err := validateProjectedServiceAccountJWT(ctx, cluster.Issuer, cluster.JWKSURL, cluster.Audience, jwt)
	if err != nil {
		return "", time.Time{}, ErrUnauthenticated
	}
	rawToken, err := randomOpaque(32)
	if err != nil {
		return "", time.Time{}, errors.New("generate workload access token")
	}
	rawToken = workloadTokenPrefix + rawToken
	tokenID, err := randomID()
	if err != nil {
		return "", time.Time{}, errors.New("generate workload token identifier")
	}
	tokenHash := sha256.Sum256([]byte(rawToken))
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", time.Time{}, errors.New("begin workload token exchange")
	}
	defer tx.Rollback(context.Background())
	var principalID, mappingID string
	err = tx.QueryRow(ctx, `SELECT m.principal_id,m.mapping_id FROM workload_identity_mappings m
		JOIN workload_clusters c USING(cluster_id) JOIN identities i ON i.principal_id=m.principal_id
		WHERE m.cluster_id=$1 AND c.status='active' AND c.config_version=$5 AND m.status='active' AND i.status='active'
		AND m.namespace=$2 AND m.service_account_name=$3 AND m.service_account_uid=$4
		FOR SHARE OF c,m,i`, clusterID, workload.Namespace, workload.ServiceAccountName,
		workload.ServiceAccountUID, cluster.Version).Scan(&principalID, &mappingID)
	if err != nil {
		return "", time.Time{}, ErrUnauthenticated
	}
	if _, err := tx.Exec(ctx, `DELETE FROM workload_access_tokens WHERE token_id IN (
		SELECT token_id FROM workload_access_tokens WHERE expires_at < now() - interval '1 day'
			OR revoked_at < now() - interval '1 day' ORDER BY created_at LIMIT 500)`); err != nil {
		return "", time.Time{}, errors.New("prune expired workload token records")
	}
	expires := time.Now().UTC().Add(workloadTokenTTL)
	if _, err := tx.Exec(ctx, `INSERT INTO workload_access_tokens (token_id,token_hash,mapping_id,principal_id,expires_at)
		VALUES ($1,$2,$3,$4,$5)`, tokenID, tokenHash[:], mappingID, principalID, expires); err != nil {
		return "", time.Time{}, errors.New("store workload access token verifier")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: SystemOrganization, ActorType: "workload",
		ActorID: principalID, Action: "auth.workload_token.exchange", ResourceType: "workload-token", ResourceID: tokenID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return "", time.Time{}, fmt.Errorf("persist workload token audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", time.Time{}, errors.New("commit workload token exchange")
	}
	return rawToken, expires, nil
}
