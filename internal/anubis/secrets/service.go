// Package secrets provides tenant-scoped secret metadata and version operations.

package secrets

import (
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
)

const maxSecretSize = cryptography.MaxPlaintextSize

var (
	ErrForbidden      = errors.New("operation is not authorized")
	ErrNotFound       = errors.New("resource not found")
	ErrConflict       = errors.New("resource already exists or is unavailable")
	ErrInvalid        = errors.New("invalid request")
	ErrUnavailable    = errors.New("secret service is unavailable")
	componentPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	secretNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

type Service struct {
	pool       *pgxpool.Pool
	audit      *audit.PostgresStore
	identities *identity.Store
	keys       *keymanagement.Service
	dynamic    *dynamiccredentials.Service
	cryptoMode string
}

func NewService(pool *pgxpool.Pool, auditStore *audit.PostgresStore, identities *identity.Store,
	keys *keymanagement.Service, dynamic *dynamiccredentials.Service, cryptoModeOption ...string) (*Service, error) {
	if pool == nil || auditStore == nil || identities == nil || keys == nil || dynamic == nil {
		return nil, errors.New("PostgreSQL, audit, identity, key-management and dynamic-credential services are required")
	}
	cryptoMode := cryptography.CryptoModeHybrid
	if len(cryptoModeOption) > 1 {
		return nil, errors.New("only one ANUBIS crypto mode may be specified")
	}
	if len(cryptoModeOption) == 1 {
		cryptoMode = cryptoModeOption[0]
	}
	if cryptoMode != cryptography.CryptoModeClassical && cryptoMode != cryptography.CryptoModePostQuantum && cryptoMode != cryptography.CryptoModeHybrid {
		return nil, errors.New("unsupported ANUBIS crypto mode")
	}
	return &Service{pool: pool, audit: auditStore, identities: identities, keys: keys, dynamic: dynamic, cryptoMode: cryptoMode}, nil
}

type Organization struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
}

type Project struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
}

type Environment struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	CreatedAt      time.Time `json:"created_at"`
}

type Secret struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      string     `json:"project_id"`
	EnvironmentID  string     `json:"environment_id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Type           string     `json:"type"`
	Tags           []string   `json:"tags"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Version        int        `json:"version"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type Version struct {
	ID        string    `json:"id"`
	Number    int       `json:"number"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

type Member struct {
	PrincipalID string `json:"principal_id"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

type SecretInput struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Type        string     `json:"type"`
	Tags        []string   `json:"tags"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Value       string     `json:"value"`
}
