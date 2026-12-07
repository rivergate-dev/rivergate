package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

const (
	apiTokenPrefix = "rg_pat_"
	maxAPITokenTTL = 90 * 24 * time.Hour
)

var ErrAPITokenNotFound = errors.New("API token not found")

type APIToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// CreateAPIToken stores a verifier and commits the issuance audit event before
// returning the one-time raw bearer token to the caller.
func (s *Store) CreateAPIToken(ctx context.Context, principalID, name string, expiresAt time.Time, requestID string) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	if principalID == "" || name == "" || len(name) > 80 || strings.IndexFunc(name, unicode.IsControl) >= 0 || requestID == "" {
		return APIToken{}, "", errors.New("invalid API token request")
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) || expiresAt.After(now.Add(maxAPITokenTTL+time.Minute)) {
		return APIToken{}, "", errors.New("API token expiry is outside the allowed range")
	}
	raw, err := randomOpaque(32)
	if err != nil {
		return APIToken{}, "", err
	}
	raw = apiTokenPrefix + raw
	id, err := randomID()
	if err != nil {
		return APIToken{}, "", err
	}
	digest := sha256.Sum256([]byte(raw))
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return APIToken{}, "", errors.New("begin API token issuance")
	}
	defer tx.Rollback(context.Background())
	var active bool
	if err := tx.QueryRow(ctx, `SELECT status = 'active' FROM identities WHERE principal_id = $1`, principalID).Scan(&active); err != nil || !active {
		return APIToken{}, "", ErrUnauthenticated
	}
	var created time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (token_id, token_hash, principal_id, name, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING created_at`, id, digest[:], principalID, name, expiresAt.UTC()).Scan(&created); err != nil {
		return APIToken{}, "", errors.New("store API token verifier")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "auth.api_token.create", ResourceType: "api-token", ResourceID: id,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return APIToken{}, "", fmt.Errorf("persist API token issuance audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return APIToken{}, "", errors.New("commit API token issuance")
	}
	return APIToken{ID: id, Name: name, CreatedAt: created, ExpiresAt: expiresAt.UTC()}, raw, nil
}

func (s *Store) ListAPITokens(ctx context.Context, principalID string) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT token_id, name, created_at, expires_at, revoked_at
		FROM api_tokens WHERE principal_id = $1 ORDER BY created_at DESC, token_id`, principalID)
	if err != nil {
		return nil, errors.New("list API tokens")
	}
	defer rows.Close()
	items := make([]APIToken, 0)
	for rows.Next() {
		var item APIToken
		if err := rows.Scan(&item.ID, &item.Name, &item.CreatedAt, &item.ExpiresAt, &item.RevokedAt); err != nil {
			return nil, errors.New("read API token metadata")
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, errors.New("read API token metadata")
	}
	return items, nil
}

func (s *Store) RevokeAPIToken(ctx context.Context, principalID, tokenID, requestID string) error {
	if principalID == "" || tokenID == "" || requestID == "" {
		return errors.New("invalid API token revocation request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin API token revocation")
	}
	defer tx.Rollback(context.Background())
	var id string
	err = tx.QueryRow(ctx, `UPDATE api_tokens SET revoked_at = now()
		WHERE token_id = $1 AND principal_id = $2 AND revoked_at IS NULL
		RETURNING token_id`, tokenID, principalID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAPITokenNotFound
	}
	if err != nil {
		return errors.New("revoke API token")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "auth.api_token.revoke", ResourceType: "api-token", ResourceID: id,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist API token revocation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit API token revocation")
	}
	return nil
}

func (s *Store) LookupAPIToken(ctx context.Context, raw string) (Session, error) {
	if strings.HasPrefix(raw, workloadTokenPrefix) {
		return s.lookupWorkloadToken(ctx, raw)
	}
	if !strings.HasPrefix(raw, apiTokenPrefix) || !validOpaque(strings.TrimPrefix(raw, apiTokenPrefix)) {
		return Session{}, ErrUnauthenticated
	}
	digest := sha256.Sum256([]byte(raw))
	var session Session
	var status string
	err := s.pool.QueryRow(ctx, `SELECT i.principal_id, i.identity_type, i.issuer, i.subject, i.email, i.display_name,
		t.expires_at, i.status FROM api_tokens t JOIN identities i USING (principal_id)
		LEFT JOIN local_credentials c USING (principal_id)
		LEFT JOIN local_bootstrap_state bs ON bs.principal_id=c.principal_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
		AND (c.principal_id IS NULL OR (NOT c.password_change_required AND
			(NOT c.login_disabled OR bs.recovery_active_until > now())))`, digest[:]).Scan(
		&session.PrincipalID, &session.IdentityType, &session.Issuer, &session.Subject, &session.Email, &session.Name,
		&session.ExpiresAt, &status)
	if err != nil || status != "active" {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
}

func (s *Store) lookupWorkloadToken(ctx context.Context, raw string) (Session, error) {
	if !validOpaque(strings.TrimPrefix(raw, workloadTokenPrefix)) {
		return Session{}, ErrUnauthenticated
	}
	digest := sha256.Sum256([]byte(raw))
	var session Session
	var status string
	err := s.pool.QueryRow(ctx, `SELECT i.principal_id,i.identity_type,i.issuer,i.subject,i.email,i.display_name,t.expires_at,i.status
		FROM workload_access_tokens t
		JOIN workload_identity_mappings m ON m.mapping_id=t.mapping_id AND m.principal_id=t.principal_id
		JOIN workload_clusters c ON c.cluster_id=m.cluster_id
		JOIN identities i ON i.principal_id=t.principal_id
		WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND t.expires_at>now()
		AND m.status='active' AND c.status='active' AND i.status='active' AND i.identity_type='machine'`, digest[:]).Scan(
		&session.PrincipalID, &session.IdentityType, &session.Issuer, &session.Subject, &session.Email, &session.Name, &session.ExpiresAt, &status)
	if err != nil || status != "active" {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
}
