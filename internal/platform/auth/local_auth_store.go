package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

const (
	localIssuer     = "rivergate-local"
	localSubject    = "bootstrap-admin"
	localUsername   = "admin"
	loginLimitCount = 5
)

var dummyPasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type LocalLoginCandidate struct {
	PrincipalID            string
	PasswordHash           string
	PasswordChangeRequired bool
	LoginAllowed           bool
}

type IdentitySummary struct {
	PrincipalID string    `json:"principal_id"`
	Type        string    `json:"type"`
	Issuer      string    `json:"issuer"`
	Subject     string    `json:"subject"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	SystemAdmin bool      `json:"system_admin"`
}

func (s *Store) InitializeLocalAdministrator(ctx context.Context, passwordHash, requestID string) (string, error) {
	if passwordHash == "" || requestID == "" {
		return "", errors.New("invalid local administrator bootstrap")
	}
	principalID, err := randomID()
	if err != nil {
		return "", err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", errors.New("begin local administrator bootstrap")
	}
	defer tx.Rollback(context.Background())
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM local_bootstrap_state)
		OR EXISTS (SELECT 1 FROM system_role_bindings WHERE role='system_admin')`).Scan(&exists); err != nil || exists {
		return "", errors.New("local administrator is already initialized")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identities (principal_id, issuer, subject, email, display_name)
		VALUES ($1,$2,$3,'','Rivergate Bootstrap Administrator')`, principalID, localIssuer, localSubject); err != nil {
		return "", errors.New("create local administrator identity")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO local_credentials (principal_id, password_hash, password_change_required)
		VALUES ($1,$2,TRUE)`, principalID, passwordHash); err != nil {
		return "", errors.New("store local administrator password verifier")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO system_role_bindings (principal_id, role, granted_by)
		VALUES ($1,'system_admin','local-bootstrap-setup')`, principalID); err != nil {
		return "", errors.New("grant initial local system administrator")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO local_bootstrap_state (singleton, principal_id) VALUES (TRUE,$1)`, principalID); err != nil {
		return "", errors.New("initialize local bootstrap state")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "operator", ActorID: "local-bootstrap-setup",
		Action: "auth.bootstrap.initialize", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return "", fmt.Errorf("persist local bootstrap audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", errors.New("commit local administrator bootstrap")
	}
	return principalID, nil
}

func (s *Store) LocalLoginCandidate(ctx context.Context, username string) LocalLoginCandidate {
	username = strings.ToLower(strings.TrimSpace(username))
	if username != localUsername {
		return LocalLoginCandidate{PasswordHash: dummyPasswordHash}
	}
	var candidate LocalLoginCandidate
	err := s.pool.QueryRow(ctx, `SELECT c.principal_id, c.password_hash, c.password_change_required,
		(i.status = 'active' AND (NOT c.login_disabled OR COALESCE(st.recovery_active_until > now(),FALSE)))
		FROM local_credentials c JOIN identities i USING (principal_id)
		JOIN local_bootstrap_state st ON st.principal_id = c.principal_id
		WHERE i.issuer = $1 AND i.subject = $2`, localIssuer, localSubject).Scan(
		&candidate.PrincipalID, &candidate.PasswordHash, &candidate.PasswordChangeRequired, &candidate.LoginAllowed)
	if err != nil {
		return LocalLoginCandidate{PasswordHash: dummyPasswordHash}
	}
	return candidate
}

func localLoginLimitKeys(username, remoteAddress string) [][32]byte {
	_ = username // A shared account bucket prevents arbitrary names growing the limiter table.
	host, _, err := net.SplitHostPort(remoteAddress)
	if err == nil {
		remoteAddress = host
	}
	if parsed := net.ParseIP(remoteAddress); parsed != nil {
		remoteAddress = parsed.String()
	}
	account := sha256.Sum256([]byte("rivergate-local-login-account\x00" + localUsername))
	address := sha256.Sum256([]byte("rivergate-local-login-address\x00" + remoteAddress))
	return [][32]byte{account, address}
}

// ReserveLocalLoginAttempt serializes account and source-address buckets in
// PostgreSQL before password verification, so concurrent instances cannot
// race through a check-then-increment limiter.
func (s *Store) ReserveLocalLoginAttempt(ctx context.Context, username, remoteAddress string) (bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("begin local login rate limit")
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `DELETE FROM local_login_limits WHERE window_started_at <= now() - interval '24 hours'`); err != nil {
		return false, errors.New("clean expired local login rate limits")
	}
	allowed := true
	for _, key := range localLoginLimitKeys(username, remoteAddress) {
		var attempts int
		err := tx.QueryRow(ctx, `INSERT INTO local_login_limits (limit_key,window_started_at,attempts)
			VALUES ($1,now(),1) ON CONFLICT (limit_key) DO UPDATE SET
			attempts=CASE WHEN local_login_limits.window_started_at <= now() - interval '15 minutes' THEN 1
				ELSE LEAST(local_login_limits.attempts + 1,$2) END,
			window_started_at=CASE WHEN local_login_limits.window_started_at <= now() - interval '15 minutes'
				THEN now() ELSE local_login_limits.window_started_at END,updated_at=now()
			RETURNING attempts`, key[:], loginLimitCount+1).Scan(&attempts)
		if err != nil {
			return false, errors.New("reserve local login attempt")
		}
		if attempts > loginLimitCount {
			allowed = false
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errors.New("commit local login rate limit")
	}
	return allowed, nil
}

func (s *Store) RecordLocalLoginFailure(ctx context.Context, username, remoteAddress, requestID string) error {
	if requestID == "" {
		return errors.New("invalid local login audit context")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin failed local login recording")
	}
	defer tx.Rollback(context.Background())
	resource := localLoginLimitKeys(username, remoteAddress)[0]
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "local-password", ActorID: "unknown",
		Action: "auth.login.failure", ResourceType: "authentication", ResourceID: hex.EncodeToString(resource[:]),
		Outcome: "failure", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist failed local login audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit failed local login record")
	}
	return nil
}

func (s *Store) CreateLocalSession(ctx context.Context, candidate LocalLoginCandidate, requestID string) (Session, string, string, error) {
	if candidate.PrincipalID == "" || requestID == "" {
		return Session{}, "", "", ErrUnauthenticated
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
	expires := time.Now().UTC().Add(SessionTTL)
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Session{}, "", "", errors.New("begin local session")
	}
	defer tx.Rollback(context.Background())
	var passwordChangeRequired bool
	var loginAllowed bool
	var recoveryLogin bool
	err = tx.QueryRow(ctx, `SELECT c.password_change_required,
		(i.status = 'active' AND (NOT c.login_disabled OR COALESCE(st.recovery_active_until > now(),FALSE))),
		COALESCE(c.login_disabled AND st.recovery_active_until > now(),FALSE)
		FROM local_credentials c JOIN identities i USING (principal_id)
		JOIN local_bootstrap_state st ON st.principal_id=c.principal_id
		WHERE c.principal_id=$1 AND c.password_hash=$2 FOR UPDATE OF c`, candidate.PrincipalID, candidate.PasswordHash).Scan(&passwordChangeRequired, &loginAllowed, &recoveryLogin)
	if err != nil || !loginAllowed {
		return Session{}, "", "", ErrUnauthenticated
	}
	if _, err := tx.Exec(ctx, `INSERT INTO auth_sessions (session_hash, csrf_hash, principal_id, expires_at)
		VALUES ($1,$2,$3,$4)`, sessionHash[:], csrfHash[:], candidate.PrincipalID, expires); err != nil {
		return Session{}, "", "", errors.New("create local authenticated session")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "local-password", ActorID: candidate.PrincipalID,
		Action: "auth.login.success", ResourceType: "session", ResourceID: hex.EncodeToString(sessionHash[:]),
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return Session{}, "", "", fmt.Errorf("persist local login audit: %w", err)
	}
	if recoveryLogin {
		if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
			Organization: SystemOrganization, ActorType: "operator", ActorID: candidate.PrincipalID,
			Action: "auth.recovery.use", ResourceType: "identity", ResourceID: candidate.PrincipalID,
			Outcome: "success", RequestID: requestID,
		}); err != nil {
			return Session{}, "", "", fmt.Errorf("persist local recovery-use audit: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, "", "", errors.New("commit local authenticated session")
	}
	return Session{PrincipalID: candidate.PrincipalID, Issuer: localIssuer, Subject: localSubject,
		Name: "Rivergate Bootstrap Administrator", ExpiresAt: expires, PasswordChangeRequired: passwordChangeRequired}, rawSession, rawCSRF, nil
}

// ActivateLocalRecovery enables local password login only after the OIDC
// administrator handoff. The database timestamp is the source of truth for
// the expiry so every API instance observes the same deadline.
func (s *Store) ActivateLocalRecovery(ctx context.Context, operatorID string, duration time.Duration, requestID string) (time.Time, error) {
	if operatorID == "" || len(operatorID) > 255 || duration <= 0 || duration > time.Hour || requestID == "" {
		return time.Time{}, errors.New("invalid local recovery activation")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return time.Time{}, errors.New("begin local recovery activation")
	}
	defer tx.Rollback(context.Background())
	var principalID string
	var handoffAt time.Time
	var previousActivation bool
	if err := tx.QueryRow(ctx, `SELECT principal_id,oidc_admin_verified_at,recovery_active_until IS NOT NULL
		FROM local_bootstrap_state WHERE singleton=TRUE FOR UPDATE`).Scan(&principalID, &handoffAt, &previousActivation); err != nil || handoffAt.IsZero() {
		return time.Time{}, errors.New("local recovery requires a verified OIDC administrator handoff")
	}
	if previousActivation {
		return time.Time{}, errors.New("close the previous recovery activation before starting another")
	}
	var disabled bool
	if err := tx.QueryRow(ctx, `SELECT login_disabled FROM local_credentials WHERE principal_id=$1 FOR UPDATE`, principalID).Scan(&disabled); err != nil || !disabled {
		return time.Time{}, errors.New("local recovery is available only after normal local login is disabled")
	}
	var expires time.Time
	if err := tx.QueryRow(ctx, `UPDATE local_bootstrap_state SET recovery_active_until=now()+($1 * interval '1 second'),
		recovery_activated_by=$2,updated_at=now() WHERE singleton=TRUE RETURNING recovery_active_until`, duration.Seconds(), operatorID).Scan(&expires); err != nil {
		return time.Time{}, errors.New("set local recovery expiry")
	}
	if _, err := tx.Exec(ctx, `UPDATE local_credentials SET password_change_required=TRUE,updated_at=now() WHERE principal_id=$1`, principalID); err != nil {
		return time.Time{}, errors.New("require recovery password rotation")
	}
	if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE principal_id=$1 AND revoked_at IS NULL`, principalID); err != nil {
		return time.Time{}, errors.New("revoke prior local recovery sessions")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "operator", ActorID: operatorID,
		Action: "auth.recovery.activate", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return time.Time{}, fmt.Errorf("persist recovery activation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, errors.New("commit local recovery activation")
	}
	return expires, nil
}

func (s *Store) DeactivateLocalRecovery(ctx context.Context, operatorID, requestID string) error {
	if operatorID == "" || len(operatorID) > 255 || requestID == "" {
		return errors.New("invalid local recovery deactivation")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin local recovery deactivation")
	}
	defer tx.Rollback(context.Background())
	var principalID string
	var hasActivation bool
	if err := tx.QueryRow(ctx, `SELECT principal_id,recovery_active_until IS NOT NULL FROM local_bootstrap_state WHERE singleton=TRUE FOR UPDATE`).Scan(&principalID, &hasActivation); err != nil {
		return errors.New("local recovery is not configured")
	}
	if !hasActivation {
		return errors.New("there is no recovery activation to close")
	}
	if _, err := tx.Exec(ctx, `UPDATE local_bootstrap_state SET recovery_active_until=NULL,recovery_activated_by=NULL,updated_at=now()
		WHERE singleton=TRUE`); err != nil {
		return errors.New("disable local recovery")
	}
	if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE principal_id=$1 AND revoked_at IS NULL`, principalID); err != nil {
		return errors.New("revoke local recovery sessions")
	}
	if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE principal_id=$1 AND revoked_at IS NULL`, principalID); err != nil {
		return errors.New("revoke local recovery API tokens")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "operator", ActorID: operatorID,
		Action: "auth.recovery.deactivate", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist recovery deactivation audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit local recovery deactivation")
	}
	return nil
}

func (s *Store) ChangeLocalPassword(ctx context.Context, session Session, rawSession, currentPassword, newPassword, requestID string) error {
	if session.PrincipalID == "" || !validOpaque(rawSession) || requestID == "" || len(newPassword) < passwordMinBytes || len(newPassword) > passwordMaxBytes || currentPassword == newPassword {
		return errors.New("invalid password change request")
	}
	var oldHash string
	if err := s.pool.QueryRow(ctx, `SELECT password_hash FROM local_credentials WHERE principal_id=$1`, session.PrincipalID).Scan(&oldHash); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		return errors.New("read local password verifier")
	}
	valid, err := VerifyPassword(ctx, oldHash, currentPassword)
	if err != nil {
		return errors.New("verify local password")
	}
	if !valid {
		if auditErr := s.audit.Append(ctx, audit.Event{
			Organization: SystemOrganization, ActorType: "local-password", ActorID: session.PrincipalID,
			Action: "auth.password.change.failure", ResourceType: "identity", ResourceID: session.PrincipalID,
			Outcome: "failure", RequestID: requestID,
		}); auditErr != nil {
			return fmt.Errorf("persist failed password-change audit: %w", auditErr)
		}
		return ErrUnauthenticated
	}
	newHash, err := HashPassword(ctx, newPassword)
	if err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin password change")
	}
	defer tx.Rollback(context.Background())
	sessionHash := sha256.Sum256([]byte(rawSession))
	command, err := tx.Exec(ctx, `UPDATE local_credentials SET password_hash=$1, password_change_required=FALSE,
		password_changed_at=now(), updated_at=now() WHERE principal_id=$2 AND password_hash=$3
		AND EXISTS (SELECT 1 FROM auth_sessions WHERE session_hash=$4 AND principal_id=$2 AND revoked_at IS NULL AND expires_at>now())`,
		newHash, session.PrincipalID, oldHash, sessionHash[:])
	if err != nil || command.RowsAffected() != 1 {
		return ErrUnauthenticated
	}
	if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now()
		WHERE principal_id=$1 AND revoked_at IS NULL`, session.PrincipalID); err != nil {
		return errors.New("revoke local administrator sessions")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "local-password", ActorID: session.PrincipalID,
		Action: "auth.password.change", ResourceType: "identity", ResourceID: session.PrincipalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist password change audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit password change")
	}
	return nil
}

func (s *Store) GrantSystemAdministrator(ctx context.Context, actorID, principalID, requestID string) error {
	if actorID == "" || principalID == "" || requestID == "" || actorID == principalID {
		return errors.New("invalid system administrator grant")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin system administrator grant")
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('rivergate-system-admin-set'))`); err != nil {
		return errors.New("serialize system administrator grant")
	}
	var actorIsAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.identity_type='human' AND i.status='active')`, actorID).Scan(&actorIsAdmin); err != nil || !actorIsAdmin {
		return errors.New("system administrator grant is not authorized")
	}
	var targetIssuer, targetStatus, targetType string
	if err := tx.QueryRow(ctx, `SELECT issuer,status,identity_type FROM identities WHERE principal_id=$1 FOR UPDATE`, principalID).Scan(&targetIssuer, &targetStatus, &targetType); err != nil || targetStatus != "active" || targetIssuer == localIssuer || targetType != "human" {
		return errors.New("target OIDC identity is unavailable")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO system_role_bindings (principal_id,role,granted_by)
		VALUES ($1,'system_admin',$2) ON CONFLICT (principal_id,role) DO NOTHING`, principalID, actorID); err != nil {
		return errors.New("grant system administrator role")
	}
	if _, err := tx.Exec(ctx, `UPDATE local_credentials SET login_disabled=TRUE,updated_at=now()
		WHERE principal_id=(SELECT principal_id FROM local_bootstrap_state WHERE singleton=TRUE)`); err != nil {
		return errors.New("disable normal local administrator login")
	}
	revoked, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now()
		WHERE principal_id=(SELECT principal_id FROM local_bootstrap_state WHERE singleton=TRUE) AND revoked_at IS NULL`)
	if err != nil {
		return errors.New("revoke local administrator API tokens")
	}
	if revoked.RowsAffected() > 0 {
		if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
			Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
			Action: "auth.local_api_tokens.revoke", ResourceType: "identity", ResourceID: principalID,
			Outcome: "success", RequestID: requestID,
		}); err != nil {
			return fmt.Errorf("persist local API token revocation audit: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE local_bootstrap_state SET oidc_admin_verified_at=COALESCE(oidc_admin_verified_at,now()),
		updated_at=now() WHERE singleton=TRUE`); err != nil {
		return errors.New("record OIDC administrator handoff")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
		Action: "auth.system_admin.grant", ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist system administrator grant audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit system administrator grant")
	}
	return nil
}

// SetOIDCIdentityStatus disables an OIDC identity and revokes its sessions and
// tokens atomically, or reactivates it without recreating any credentials.
func (s *Store) SetOIDCIdentityStatus(ctx context.Context, actorID, principalID, status, requestID string) error {
	if actorID == "" || principalID == "" || actorID == principalID || requestID == "" ||
		(status != "active" && status != "disabled") {
		return errors.New("invalid OIDC identity status change")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return errors.New("begin OIDC identity status change")
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('rivergate-system-admin-set'))`); err != nil {
		return errors.New("serialize OIDC administrator status changes")
	}
	var actorAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING (principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active' AND i.identity_type='human')`, actorID).Scan(&actorAdmin); err != nil || !actorAdmin {
		return errors.New("identity status change is not authorized")
	}
	var issuer, currentStatus, identityType string
	if err := tx.QueryRow(ctx, `SELECT issuer,status,identity_type FROM identities WHERE principal_id=$1 FOR UPDATE`, principalID).Scan(&issuer, &currentStatus, &identityType); err != nil || issuer == localIssuer || identityType != "human" {
		return errors.New("target OIDC identity is unavailable")
	}
	if status == "disabled" && currentStatus != "disabled" {
		var otherActiveAdmins int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM identities i JOIN system_role_bindings b USING (principal_id)
			WHERE i.issuer<>$1 AND i.status='active' AND b.role='system_admin' AND i.principal_id<>$2`, localIssuer, principalID).Scan(&otherActiveAdmins); err != nil {
			return errors.New("check remaining OIDC administrators")
		}
		if otherActiveAdmins == 0 {
			return errors.New("cannot disable the last active OIDC system administrator")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE identities SET status=$1,updated_at=now() WHERE principal_id=$2`, status, principalID); err != nil {
		return errors.New("update OIDC identity status")
	}
	if status == "disabled" {
		if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE principal_id=$1 AND revoked_at IS NULL`, principalID); err != nil {
			return errors.New("revoke disabled OIDC identity sessions")
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE principal_id=$1 AND revoked_at IS NULL`, principalID); err != nil {
			return errors.New("revoke disabled OIDC identity tokens")
		}
	}
	action := "auth.identity.enable"
	if status == "disabled" {
		action = "auth.identity.disable"
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
		Action: action, ResourceType: "identity", ResourceID: principalID,
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return fmt.Errorf("persist OIDC identity status audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit OIDC identity status change")
	}
	return nil
}

func (s *Store) ListIdentities(ctx context.Context, actorID, requestID string) ([]IdentitySummary, error) {
	if actorID == "" || requestID == "" {
		return nil, errors.New("invalid identity-list request")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		return nil, errors.New("begin identity listing")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING(principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.identity_type='human' AND i.status='active')`, actorID).Scan(&admin); err != nil || !admin {
		return nil, errors.New("identity listing is not authorized")
	}
	rows, err := tx.Query(ctx, `SELECT i.principal_id,i.identity_type,i.issuer,i.subject,i.email,i.display_name,i.status,i.created_at,
		EXISTS (SELECT 1 FROM system_role_bindings b WHERE b.principal_id=i.principal_id AND b.role='system_admin')
		FROM identities i ORDER BY i.created_at,i.principal_id LIMIT 500`)
	if err != nil {
		return nil, errors.New("list identity records")
	}
	items := make([]IdentitySummary, 0)
	for rows.Next() {
		var item IdentitySummary
		if err := rows.Scan(&item.PrincipalID, &item.Type, &item.Issuer, &item.Subject, &item.Email, &item.Name, &item.Status, &item.CreatedAt, &item.SystemAdmin); err != nil {
			rows.Close()
			return nil, errors.New("read identity records")
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errors.New("read identity records")
	}
	rows.Close()
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
		Action: "identity.list", ResourceType: "identities", ResourceID: "all",
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return nil, fmt.Errorf("persist identity-list audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, errors.New("commit identity listing")
	}
	return items, nil
}
