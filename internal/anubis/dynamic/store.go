package dynamiccredentials

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

type ProviderConfig struct {
	Type                     string `json:"type"`
	DSN                      string `json:"-"`
	AllowInsecureDevelopment bool
	AllowedTargets           []string `json:"-"`
}

func (ProviderConfig) String() string   { return "<dynamic provider config redacted>" }
func (ProviderConfig) GoString() string { return "<dynamic provider config redacted>" }

type ProviderFactory func(ProviderConfig) (Provider, error)

type Service struct {
	pool                     *pgxpool.Pool
	keys                     *keymanagement.Service
	audit                    *audit.PostgresStore
	factory                  ProviderFactory
	allowInsecureDevelopment bool
	allowedTargets           []string
}

type ProviderMetadata struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	Type           string    `json:"type"`
	Host           string    `json:"host"`
	Port           uint16    `json:"port"`
	Database       string    `json:"database"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type storedProvider struct {
	ProviderMetadata
	ConfigVersion          uint32
	OrganizationKeyID      string
	OrganizationKeyVersion uint32
	WrappedDataKey         []byte
	Nonce                  []byte
	Ciphertext             []byte
}

func NewService(pool *pgxpool.Pool, keys *keymanagement.Service, auditStore *audit.PostgresStore,
	factory ProviderFactory, allowInsecureDevelopment bool, allowedTargets []string) (*Service, error) {
	if pool == nil || keys == nil || auditStore == nil || factory == nil {
		return nil, errors.New("PostgreSQL, key-management service, audit store and dynamic credential provider factory are required")
	}
	return &Service{pool: pool, keys: keys, audit: auditStore, factory: factory,
		allowInsecureDevelopment: allowInsecureDevelopment, allowedTargets: append([]string(nil), allowedTargets...)}, nil
}

func (s *Service) RegisterPostgresProvider(ctx context.Context, organizationID, projectID, actorID, requestID, dsn string) (ProviderMetadata, error) {
	return s.RegisterProvider(ctx, organizationID, projectID, actorID, requestID, "postgresql", []byte(dsn))
}

func (s *Service) RegisterProvider(ctx context.Context, organizationID, projectID, actorID, requestID, providerType string, rawConfig []byte) (ProviderMetadata, error) {
	if !validIdentifier(organizationID) || !validIdentifier(projectID) || !validIdentifier(actorID) ||
		!validIdentifier(requestID) || len(rawConfig) == 0 || len(rawConfig) > 8192 ||
		(providerType != "postgresql" && providerType != "redis") {
		return ProviderMetadata{}, ErrInvalidLease
	}
	provider, err := s.factory(ProviderConfig{Type: providerType, DSN: string(rawConfig), AllowInsecureDevelopment: s.allowInsecureDevelopment,
		AllowedTargets: append([]string(nil), s.allowedTargets...)})
	if err != nil {
		if auditErr := s.recordProviderFailure(ctx, organizationID, actorID, requestID); auditErr != nil {
			return ProviderMetadata{}, auditErr
		}
		return ProviderMetadata{}, errors.New("invalid dynamic credential provider configuration")
	}
	defer closeProvider(provider)
	validator, ok := provider.(interface{ ValidateTarget(context.Context) error })
	if !ok {
		if auditErr := s.recordProviderFailure(ctx, organizationID, actorID, requestID); auditErr != nil {
			return ProviderMetadata{}, auditErr
		}
		return ProviderMetadata{}, errors.New("dynamic credential provider validation is unavailable")
	}
	if err := validator.ValidateTarget(ctx); err != nil {
		if auditErr := s.recordProviderFailure(ctx, organizationID, actorID, requestID); auditErr != nil {
			return ProviderMetadata{}, auditErr
		}
		return ProviderMetadata{}, errors.New("dynamic credential target validation failed")
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return ProviderMetadata{}, errors.New("generate dynamic credential provider ID")
	}
	providerID := hex.EncodeToString(idBytes[:])
	target := provider.Target()
	metadata := ProviderMetadata{ID: providerID, OrganizationID: organizationID, ProjectID: projectID,
		Type: providerType, Host: target.Host, Port: target.Port, Database: target.Database, Status: "active"}
	dataKey := make([]byte, cryptography.AES256KeySize)
	if _, err := rand.Read(dataKey); err != nil {
		return ProviderMetadata{}, errors.New("generate provider configuration key")
	}
	defer clear(dataKey)
	var organizationKey keymanagement.Reference
	var wrapped []byte
	err = s.keys.WithOrganizationKEK(ctx, organizationID, func(orgKey []byte, ref keymanagement.Reference) error {
		organizationKey = ref
		wrapContext := cryptography.KeyWrapContext{OrganizationID: organizationID,
			ParentKeyID: ref.ID, ParentKeyVersion: ref.Version,
			ChildKeyID: providerID, ChildKeyVersion: 1, Purpose: "dynamic-credential-provider-config"}
		var wrapErr error
		wrapped, wrapErr = cryptography.WrapKey(orgKey, dataKey, wrapContext)
		return wrapErr
	})
	if err != nil {
		return ProviderMetadata{}, errors.New("wrap dynamic credential provider configuration key")
	}
	aad := providerConfigAAD(organizationID, projectID, providerID, 1)
	nonce, ciphertext, err := cryptography.Seal(dataKey, rawConfig, aad)
	if err != nil {
		return ProviderMetadata{}, errors.New("encrypt dynamic credential provider configuration")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ProviderMetadata{}, errors.New("begin dynamic credential provider registration")
	}
	defer rollback(tx)
	var activeKeyID string
	var activeKeyVersion uint32
	if err := tx.QueryRow(ctx, `SELECT key_id,key_version FROM key_records
		WHERE organization_id=$1 AND project_id IS NULL AND key_type='organization_kek' AND status='active' FOR SHARE`,
		organizationID).Scan(&activeKeyID, &activeKeyVersion); err != nil ||
		activeKeyID != organizationKey.ID || activeKeyVersion != organizationKey.Version {
		return ProviderMetadata{}, errors.New("organization key changed during provider registration")
	}
	err = tx.QueryRow(ctx, `INSERT INTO dynamic_credential_providers
		(provider_id,organization_id,project_id,provider_type,target_host,target_port,target_database,
		config_version,organization_key_id,organization_key_version,wrapped_data_key,config_nonce,encrypted_config,status,configured_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11,$12,'active',$13)
		RETURNING created_at,updated_at`, providerID, organizationID, projectID, providerType, target.Host, target.Port,
		target.Database, organizationKey.ID, organizationKey.Version, wrapped, nonce, ciphertext, actorID).
		Scan(&metadata.CreatedAt, &metadata.UpdatedAt)
	if err != nil {
		return ProviderMetadata{}, errors.New("store encrypted dynamic credential provider configuration")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID,
		ActorType: "human", ActorID: actorID, Action: "dynamic.provider.register",
		ResourceType: "dynamic-credential-provider", ResourceID: providerID,
		Outcome: "success", RequestID: requestID}); err != nil {
		return ProviderMetadata{}, errors.New("persist dynamic credential provider audit event")
	}
	if err := tx.Commit(ctx); err != nil {
		return ProviderMetadata{}, errors.New("commit dynamic credential provider registration")
	}
	return metadata, nil
}

func closeProvider(provider Provider) {
	if closer, ok := provider.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

func (s *Service) recordProviderFailure(ctx context.Context, organizationID, actorID, requestID string) error {
	if err := s.audit.Append(ctx, audit.Event{Organization: organizationID, ActorType: "human", ActorID: actorID,
		Action: "dynamic.provider.register", ResourceType: "dynamic-credential-provider",
		ResourceID: "unregistered", Outcome: "failure", RequestID: requestID}); err != nil {
		return errors.New("persist dynamic credential provider failure audit event")
	}
	return nil
}

func (s *Service) ListProviders(ctx context.Context, organizationID, projectID string) ([]ProviderMetadata, error) {
	rows, err := s.pool.Query(ctx, `SELECT provider_id,organization_id,project_id,provider_type,target_host,
		target_port,target_database,status,created_at,updated_at FROM dynamic_credential_providers
		WHERE organization_id=$1 AND project_id=$2 ORDER BY created_at DESC`, organizationID, projectID)
	if err != nil {
		return nil, errors.New("read dynamic credential providers")
	}
	defer rows.Close()
	items := make([]ProviderMetadata, 0)
	for rows.Next() {
		var item ProviderMetadata
		if err := rows.Scan(&item.ID, &item.OrganizationID, &item.ProjectID, &item.Type,
			&item.Host, &item.Port, &item.Database, &item.Status, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, errors.New("read dynamic credential provider metadata")
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, errors.New("read dynamic credential provider metadata")
	}
	return items, nil
}

func (s *Service) loadProvider(ctx context.Context, organizationID, projectID, providerID string) (Provider, error) {
	var record storedProvider
	err := s.pool.QueryRow(ctx, `SELECT provider_id,organization_id,project_id,provider_type,target_host,
		target_port,target_database,status,created_at,updated_at,config_version,organization_key_id,organization_key_version,
		wrapped_data_key,config_nonce,encrypted_config FROM dynamic_credential_providers
		WHERE organization_id=$1 AND project_id=$2 AND provider_id=$3 AND status='active'`,
		organizationID, projectID, providerID).Scan(&record.ID, &record.OrganizationID, &record.ProjectID,
		&record.Type, &record.Host, &record.Port, &record.Database, &record.Status, &record.CreatedAt,
		&record.UpdatedAt, &record.ConfigVersion, &record.OrganizationKeyID, &record.OrganizationKeyVersion,
		&record.WrappedDataKey, &record.Nonce, &record.Ciphertext)
	if err != nil {
		return nil, errors.New("load dynamic credential provider")
	}
	var config []byte
	keyRef := keymanagement.Reference{ID: record.OrganizationKeyID, Version: record.OrganizationKeyVersion}
	err = s.keys.WithOrganizationKEKVersion(ctx, organizationID, keyRef, func(orgKey []byte, ref keymanagement.Reference) error {
		wrapContext := cryptography.KeyWrapContext{OrganizationID: organizationID,
			ParentKeyID: ref.ID, ParentKeyVersion: ref.Version, ChildKeyID: providerID,
			ChildKeyVersion: record.ConfigVersion, Purpose: "dynamic-credential-provider-config"}
		dataKey, unwrapErr := cryptography.UnwrapKey(orgKey, record.WrappedDataKey, wrapContext)
		if unwrapErr != nil || len(dataKey) != cryptography.AES256KeySize {
			clear(dataKey)
			return errors.New("unwrap dynamic provider configuration key")
		}
		defer clear(dataKey)
		plain, openErr := cryptography.Open(dataKey, record.Nonce, record.Ciphertext,
			providerConfigAAD(organizationID, projectID, providerID, record.ConfigVersion))
		if openErr != nil {
			return openErr
		}
		config = plain
		return nil
	})
	if err != nil {
		return nil, errors.New("decrypt dynamic credential provider configuration")
	}
	defer clear(config)
	provider, err := s.factory(ProviderConfig{Type: record.Type, DSN: string(config), AllowInsecureDevelopment: s.allowInsecureDevelopment,
		AllowedTargets: append([]string(nil), s.allowedTargets...)})
	if err != nil {
		return nil, errors.New("load dynamic credential provider configuration")
	}
	return provider, nil
}

func providerConfigAAD(organizationID, projectID, providerID string, version uint32) []byte {
	return []byte(fmt.Sprintf("RIVERGATE-DYNAMIC-PROVIDER-CONFIG\x00%d\x00%s\x00%s\x00%s\x00%d",
		cryptography.EnvelopeFormatVersion, organizationID, projectID, providerID, version))
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:@/-", r)) {
			return false
		}
	}
	return true
}

func rollback(tx pgx.Tx) {
	_ = tx.Rollback(context.Background())
}
