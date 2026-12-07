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
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

const (
	SystemOrganization = "rivergate-system"
	SessionTTL         = 8 * time.Hour
)

var ErrUnauthenticated = errors.New("authentication required")

type Session struct {
	PrincipalID            string
	IdentityType           string
	Issuer                 string
	Subject                string
	Email                  string
	Name                   string
	ExpiresAt              time.Time
	PasswordChangeRequired bool
}

type Store struct {
	pool  *pgxpool.Pool
	audit *audit.PostgresStore
}

// PrincipalAuditActorType preserves the machine-versus-human distinction in
// security audit records. Unknown identities fail closed at read call sites.
func (s *Store) PrincipalAuditActorType(ctx context.Context, principalID string) (string, error) {
	var identityType string
	if err := s.pool.QueryRow(ctx, `SELECT identity_type FROM identities WHERE principal_id=$1 AND status='active'`, principalID).Scan(&identityType); err != nil {
		return "", errors.New("read principal identity type")
	}
	switch identityType {
	case "human":
		return "human", nil
	case "machine":
		return "workload", nil
	default:
		return "", errors.New("principal identity type is invalid")
	}
}

func (s *Store) RecordWorkloadOperationDenied(ctx context.Context, principalID, requestID string) error {
	if principalID == "" || requestID == "" {
		return errors.New("invalid workload denial audit request")
	}
	return s.audit.Append(ctx, audit.Event{Organization: SystemOrganization, ActorType: "workload", ActorID: principalID,
		Action: "workload.operation.denied", ResourceType: "operator-api", ResourceID: "outside-secret-read",
		Outcome: "denied", RequestID: requestID})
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
	err = tx.QueryRow(ctx, `INSERT INTO identities (principal_id, issuer, subject, email, email_verified, display_name,identity_type)
		VALUES ($1,$2,$3,$4,$5,$6,'human')
		ON CONFLICT (issuer, subject) DO UPDATE SET email = EXCLUDED.email,
			email_verified = EXCLUDED.email_verified, display_name = EXCLUDED.display_name, updated_at = now()
		WHERE identities.identity_type='human'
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
	session, err := s.LookupSessionAny(ctx, raw)
	if err != nil || session.PasswordChangeRequired {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
}

// LookupSessionAny permits only the session and forced-password-change routes
// to inspect a session before the local bootstrap password is changed.
func (s *Store) LookupSessionAny(ctx context.Context, raw string) (Session, error) {
	if !validOpaque(raw) {
		return Session{}, ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(raw))
	var session Session
	var status string
	var passwordChangeRequired bool
	err := s.pool.QueryRow(ctx, `SELECT i.principal_id, i.issuer, i.subject, i.email, i.display_name,
		a.expires_at, i.status, COALESCE(c.password_change_required,FALSE)
		FROM auth_sessions a JOIN identities i USING (principal_id)
		LEFT JOIN local_credentials c USING (principal_id)
		LEFT JOIN local_bootstrap_state bs ON bs.principal_id=c.principal_id
		WHERE a.session_hash = $1 AND a.revoked_at IS NULL AND a.expires_at > now()
		AND (c.principal_id IS NULL OR NOT c.login_disabled OR bs.recovery_active_until > now())`, hash[:]).Scan(
		&session.PrincipalID, &session.Issuer, &session.Subject, &session.Email, &session.Name,
		&session.ExpiresAt, &status, &passwordChangeRequired)
	if err != nil || status != "active" {
		return Session{}, ErrUnauthenticated
	}
	session.PasswordChangeRequired = passwordChangeRequired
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

func randomID() (string, error) {
	var data [16]byte
	if _, err := io.ReadFull(rand.Reader, data[:]); err != nil {
		return "", errors.New("generate identity identifier")
	}
	return hex.EncodeToString(data[:]), nil
}
