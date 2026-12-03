package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/audit"
)

const (
	SystemOrganization = "rivergate-system"
	SessionTTL         = 8 * time.Hour
)

var ErrUnauthenticated = errors.New("authentication required")

type Session struct {
	PrincipalID string
	Issuer      string
	Subject     string
	Email       string
	Name        string
	ExpiresAt   time.Time
}

type Store struct {
	pool  *pgxpool.Pool
	audit *audit.PostgresStore
}

func NewStore(pool *pgxpool.Pool, auditStore *audit.PostgresStore) (*Store, error) {
	if pool == nil || auditStore == nil {
		return nil, errors.New("PostgreSQL pool and audit store are required")
	}
	return &Store{pool: pool, audit: auditStore}, nil
}

// CreateSession records or refreshes an issuer/subject identity, creates a
// hashed session, and commits the login audit event atomically.
func (s *Store) CreateSession(ctx context.Context, identity Identity, requestID string) (Session, string, string, error) {
	if identity.Issuer == "" || identity.Subject == "" || len(identity.Issuer) > 2048 || len(identity.Subject) > 512 ||
		len(identity.Email) > 320 || len(identity.Name) > 512 || requestID == "" {
		return Session{}, "", "", errors.New("invalid authenticated identity")
	}
	rawSession, err := randomOpaque(32)
	if err != nil {
		return Session{}, "", "", err
	}
	rawCSRF, err := randomOpaque(32)
	if err != nil {
		return Session{}, "", "", err
	}
	sessionHash := sha256.Sum256([]byte(rawSession))
	csrfHash := sha256.Sum256([]byte(rawCSRF))
	principalID, err := randomID()
	if err != nil {
		return Session{}, "", "", err
	}
	expires := time.Now().UTC().Add(SessionTTL)
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Session{}, "", "", errors.New("begin identity session transaction")
	}
	defer tx.Rollback(context.Background())
	var status string
	err = tx.QueryRow(ctx, `INSERT INTO identities (principal_id, issuer, subject, email, email_verified, display_name)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (issuer, subject) DO UPDATE SET email = EXCLUDED.email,
			email_verified = EXCLUDED.email_verified, display_name = EXCLUDED.display_name, updated_at = now()
		RETURNING principal_id, status`, principalID, identity.Issuer, identity.Subject, identity.Email,
		identity.EmailVerified, identity.Name).Scan(&principalID, &status)
	if err != nil || status != "active" {
		return Session{}, "", "", ErrUnauthenticated
	}
	if _, err := tx.Exec(ctx, `INSERT INTO auth_sessions (session_hash, csrf_hash, principal_id, expires_at)
		VALUES ($1,$2,$3,$4)`, sessionHash[:], csrfHash[:], principalID, expires); err != nil {
		return Session{}, "", "", errors.New("create authenticated session")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "auth.login.success", ResourceType: "session", ResourceID: hex.EncodeToString(sessionHash[:]),
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Session{}, "", "", fmt.Errorf("persist login audit event: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, "", "", errors.New("commit authenticated session")
	}
	return Session{PrincipalID: principalID, Issuer: identity.Issuer, Subject: identity.Subject,
		Email: identity.Email, Name: identity.Name, ExpiresAt: expires}, rawSession, rawCSRF, nil
}

func (s *Store) LookupSession(ctx context.Context, raw string) (Session, error) {
	if !validOpaque(raw) {
		return Session{}, ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(raw))
	var session Session
	var status string
	err := s.pool.QueryRow(ctx, `SELECT i.principal_id, i.issuer, i.subject, i.email, i.display_name,
		a.expires_at, i.status FROM auth_sessions a JOIN identities i USING (principal_id)
		WHERE a.session_hash = $1 AND a.revoked_at IS NULL AND a.expires_at > now()`, hash[:]).Scan(
		&session.PrincipalID, &session.Issuer, &session.Subject, &session.Email, &session.Name,
		&session.ExpiresAt, &status)
	if err != nil || status != "active" {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
}

func (s *Store) ValidateCSRF(ctx context.Context, rawSession, csrf string) error {
	if !validOpaque(rawSession) || !validOpaque(csrf) {
		return ErrUnauthenticated
	}
	sessionHash := sha256.Sum256([]byte(rawSession))
	csrfHash := sha256.Sum256([]byte(csrf))
	var stored []byte
	err := s.pool.QueryRow(ctx, `SELECT csrf_hash FROM auth_sessions WHERE session_hash = $1
		AND revoked_at IS NULL AND expires_at > now()`, sessionHash[:]).Scan(&stored)
	if err != nil || len(stored) != sha256.Size || subtle.ConstantTimeCompare(stored, csrfHash[:]) != 1 {
		return ErrUnauthenticated
	}
	return nil
}

func (s *Store) RevokeSession(ctx context.Context, raw, requestID string) error {
	if !validOpaque(raw) || requestID == "" {
		return ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(raw))
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin session revocation")
	}
	defer tx.Rollback(context.Background())
	var principalID string
	err = tx.QueryRow(ctx, `UPDATE auth_sessions SET revoked_at = now() WHERE session_hash = $1
		AND revoked_at IS NULL RETURNING principal_id`, hash[:]).Scan(&principalID)
	if err != nil {
		return ErrUnauthenticated
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "auth.logout", ResourceType: "session", ResourceID: hex.EncodeToString(hash[:]),
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist logout audit event: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit session revocation")
	}
	return nil
}

// IssueBootstrap stores only the token digest and allows one pending credential.
// Reissue is possible only after an unclaimed credential expires; the bootstrap
// path can never add a second administrator after the initial claim.
func (s *Store) IssueBootstrap(ctx context.Context, tokenHash []byte, expires time.Time, requestID string) error {
	if len(tokenHash) != sha256.Size || !expires.After(time.Now()) || expires.After(time.Now().Add(24*time.Hour)) || requestID == "" {
		return errors.New("invalid bootstrap credential")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin bootstrap issuance")
	}
	defer tx.Rollback(context.Background())
	var administratorExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings WHERE role = 'system_admin')`).Scan(&administratorExists); err != nil {
		return errors.New("check initial administrator state")
	}
	if administratorExists {
		return errors.New("initial system administrator has already been claimed")
	}
	command, err := tx.Exec(ctx, `INSERT INTO bootstrap_credentials (singleton, token_hash, expires_at)
		VALUES (TRUE,$1,$2) ON CONFLICT (singleton) DO UPDATE SET token_hash = EXCLUDED.token_hash,
		expires_at = EXCLUDED.expires_at, issued_at = now(), consumed_at = NULL, consumed_by = NULL
		WHERE bootstrap_credentials.consumed_at IS NULL AND bootstrap_credentials.expires_at <= now()`, tokenHash, expires)
	if err != nil || command.RowsAffected() != 1 {
		return errors.New("a valid unclaimed bootstrap credential already exists")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "operator", ActorID: "local-bootstrap-command",
		Action: "auth.bootstrap.issue", ResourceType: "bootstrap-credential", ResourceID: "initial-admin",
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist bootstrap issuance audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit bootstrap issuance")
	}
	return nil
}

func (s *Store) ClaimBootstrap(ctx context.Context, principalID, token string, requestID string) error {
	if principalID == "" || !validOpaque(token) || requestID == "" {
		return errors.New("invalid bootstrap claim")
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin bootstrap claim")
	}
	defer tx.Rollback(context.Background())
	var activeIdentity bool
	if err := tx.QueryRow(ctx, `SELECT status = 'active' FROM identities WHERE principal_id = $1`, principalID).Scan(&activeIdentity); err != nil || !activeIdentity {
		return errors.New("bootstrap claimant identity is unavailable")
	}
	var stored []byte
	var expires time.Time
	var consumed *time.Time
	if err := tx.QueryRow(ctx, `SELECT token_hash, expires_at, consumed_at FROM bootstrap_credentials
		WHERE singleton = TRUE AND expires_at > now() FOR UPDATE`).Scan(&stored, &expires, &consumed); err != nil || consumed != nil ||
		len(stored) != sha256.Size || subtle.ConstantTimeCompare(stored, digest[:]) != 1 {
		return errors.New("bootstrap credential is invalid, expired, or already consumed")
	}
	var administratorExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings WHERE role = 'system_admin')`).Scan(&administratorExists); err != nil || administratorExists {
		return errors.New("initial system administrator has already been claimed")
	}
	command, err := tx.Exec(ctx, `UPDATE bootstrap_credentials SET consumed_at = now(), consumed_by = $1
		WHERE singleton = TRUE AND consumed_at IS NULL`, principalID)
	if err != nil || command.RowsAffected() != 1 {
		return errors.New("consume bootstrap credential")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO system_role_bindings (principal_id, role, granted_by)
		VALUES ($1, 'system_admin', 'one-time-bootstrap')`, principalID); err != nil {
		return errors.New("grant initial system administrator")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: principalID,
		Action: "auth.bootstrap.claim", ResourceType: "system-role", ResourceID: "system_admin",
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist bootstrap claim audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit bootstrap claim")
	}
	return nil
}

func randomID() (string, error) {
	var data [16]byte
	if _, err := io.ReadFull(rand.Reader, data[:]); err != nil {
		return "", errors.New("generate identity identifier")
	}
	return hex.EncodeToString(data[:]), nil
}
