// Package postgres implements short-lived PostgreSQL login roles for ANUBIS.
package postgres

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/dynamiccredentials"
)

type Config struct {
	DSN                      string
	AllowInsecureDevelopment bool
	AllowedTargets           []string
}

const providerOperationTimeout = 15 * time.Second

type Provider struct {
	dsn    string
	target dynamiccredentials.Target
}

func (*Provider) String() string   { return "<PostgreSQL dynamic credential provider redacted>" }
func (*Provider) GoString() string { return "<PostgreSQL dynamic credential provider redacted>" }

func New(config Config) (*Provider, error) {
	if config.DSN == "" {
		return nil, errors.New("PostgreSQL dynamic credential DSN is required")
	}
	parsed, err := pgx.ParseConfig(config.DSN)
	if err != nil || parsed.Host == "" || parsed.Port < 1 || parsed.Port > 65535 || parsed.Database == "" {
		return nil, errors.New("invalid PostgreSQL dynamic credential DSN")
	}
	if !targetAllowed(parsed.Host, parsed.Port, config.AllowedTargets) {
		return nil, errors.New("PostgreSQL credential target is not allowlisted")
	}
	if parsed.TLSConfig == nil {
		if !config.AllowInsecureDevelopment {
			return nil, errors.New("PostgreSQL credential target requires verified TLS")
		}
	} else if parsed.TLSConfig.InsecureSkipVerify || parsed.TLSConfig.ServerName == "" {
		return nil, errors.New("PostgreSQL credential target requires verified TLS")
	}
	return &Provider{
		dsn:    config.DSN,
		target: dynamiccredentials.Target{Host: parsed.Host, Port: uint16(parsed.Port), Database: parsed.Database},
	}, nil
}

func targetAllowed(host string, port uint16, allowed []string) bool {
	requested := net.JoinHostPort(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), strconv.Itoa(int(port)))
	for _, candidate := range allowed {
		if candidate == requested {
			return true
		}
	}
	return false
}

func (p *Provider) Target() dynamiccredentials.Target { return p.target }

// ValidateTarget verifies the installed provider functions and fails closed
// when PostgreSQL is configured to log bound parameter values.
func (p *Provider) ValidateTarget(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, providerOperationTimeout)
	defer cancel()
	conn, err := p.connect(ctx)
	if err != nil {
		return errors.New("connect to PostgreSQL credential target")
	}
	defer conn.Close(context.Background())
	if err := verifySafeLogging(ctx, conn); err != nil {
		return err
	}
	var functionsReady bool
	err = conn.QueryRow(ctx, `SELECT
		to_regprocedure('rivergate_dynamic.issue_lease(text,text,timestamp with time zone)') IS NOT NULL AND
		to_regprocedure('rivergate_dynamic.renew_lease(text,text,timestamp with time zone)') IS NOT NULL AND
		to_regprocedure('rivergate_dynamic.revoke_lease(text)') IS NOT NULL`).Scan(&functionsReady)
	if err != nil || !functionsReady {
		return errors.New("PostgreSQL dynamic credential functions are not installed")
	}
	return nil
}

func (p *Provider) Issue(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	if err := dynamiccredentials.ValidateIssueRequest(request, time.Now()); err != nil {
		return err
	}
	return p.call(ctx, `SELECT rivergate_dynamic.issue_lease($1,$2,$3)`, roleName(request.LeaseID), string(request.Password), request.ExpiresAt.UTC())
}

func (p *Provider) Renew(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	if err := dynamiccredentials.ValidateIssueRequest(request, time.Now()); err != nil {
		return err
	}
	return p.call(ctx, `SELECT rivergate_dynamic.renew_lease($1,$2,$3)`, roleName(request.LeaseID), string(request.Password), request.ExpiresAt.UTC())
}

func (p *Provider) Revoke(ctx context.Context, leaseID string) error {
	if !validLeaseID(leaseID) {
		return dynamiccredentials.ErrInvalidLease
	}
	ctx, cancel := context.WithTimeout(ctx, providerOperationTimeout)
	defer cancel()
	conn, err := p.connect(ctx)
	if err != nil {
		return errors.New("connect to PostgreSQL credential target")
	}
	defer conn.Close(context.Background())
	if err := verifySafeLogging(ctx, conn); err != nil {
		return err
	}
	var revoked bool
	if err := conn.QueryRow(ctx, `SELECT rivergate_dynamic.revoke_lease($1)`, roleName(leaseID)).Scan(&revoked); err != nil || !revoked {
		return errors.New("revoke PostgreSQL dynamic credential")
	}
	return nil
}

func (p *Provider) call(ctx context.Context, query string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, providerOperationTimeout)
	defer cancel()
	conn, err := p.connect(ctx)
	if err != nil {
		return errors.New("connect to PostgreSQL credential target")
	}
	defer conn.Close(context.Background())
	if err := verifySafeLogging(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, query, args...); err != nil {
		return errors.New("PostgreSQL dynamic credential operation failed")
	}
	return nil
}

func (p *Provider) connect(ctx context.Context) (*pgx.Conn, error) {
	conn, err := pgx.Connect(ctx, p.dsn)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func verifySafeLogging(ctx context.Context, conn *pgx.Conn) error {
	var parameterLimit, errorParameterLimit, auditParameterLogging, statementLogging, auditClasses, passwordEncryption string
	var statementDuration, statementSampleDuration string
	err := conn.QueryRow(ctx, `SELECT current_setting('log_parameter_max_length'),
		current_setting('log_parameter_max_length_on_error'),
		COALESCE(current_setting('pgaudit.log_parameter', TRUE), 'off'),
		current_setting('log_statement'),
		COALESCE(current_setting('pgaudit.log', TRUE), ''),
		current_setting('password_encryption'),
		current_setting('log_min_duration_statement'),
		current_setting('log_min_duration_sample')`).Scan(
		&parameterLimit, &errorParameterLimit, &auditParameterLogging, &statementLogging, &auditClasses,
		&passwordEncryption, &statementDuration, &statementSampleDuration)
	if err != nil {
		return errors.New("verify PostgreSQL credential logging configuration")
	}
	auditParametersSafe := strings.EqualFold(auditParameterLogging, "off") || strings.EqualFold(auditParameterLogging, "false") || auditParameterLogging == "0"
	if parameterLimit != "0" || errorParameterLimit != "0" || !auditParametersSafe || !strings.EqualFold(statementLogging, "none") ||
		(strings.TrimSpace(auditClasses) != "" && !strings.EqualFold(strings.TrimSpace(auditClasses), "none")) ||
		!strings.EqualFold(passwordEncryption, "scram-sha-256") || statementDuration != "-1" || statementSampleDuration != "-1" {
		return errors.New("PostgreSQL target does not meet dynamic credential logging and password policy")
	}
	return nil
}

func roleName(leaseID string) string { return "rg_" + leaseID }

func validLeaseID(leaseID string) bool {
	if len(leaseID) != 32 {
		return false
	}
	for _, r := range leaseID {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

var _ dynamiccredentials.Provider = (*Provider)(nil)
