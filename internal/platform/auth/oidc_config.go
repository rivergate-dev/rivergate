package identity

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
)

var ErrOIDCNotConfigured = errors.New("OIDC provider is not configured")

type OIDCProviderConfig struct {
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	RedirectURL string `json:"redirect_url"`
	Version     uint32 `json:"version"`
}

type storedOIDCProvider struct {
	OIDCProviderConfig
	ClientSecret string
}

func validateOIDCProviderConfig(config OIDCProviderConfig, secret string, production bool) error {
	issuer, err := url.Parse(config.Issuer)
	if err != nil || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" ||
		(config.Issuer != strings.TrimRight(config.Issuer, "/")) || config.ClientID == "" || len(config.ClientID) > 512 ||
		secret == "" || len(secret) > 4096 {
		return errors.New("invalid OIDC provider settings")
	}
	redirect, err := url.Parse(config.RedirectURL)
	if err != nil || redirect.Host == "" || redirect.User != nil || redirect.RawQuery != "" || redirect.Fragment != "" || redirect.Path != "/auth/oidc/callback" {
		return errors.New("invalid OIDC redirect URL")
	}
	loopback := redirect.Hostname() == "127.0.0.1" || strings.EqualFold(redirect.Hostname(), "localhost") || redirect.Hostname() == "::1"
	if (issuer.Scheme != "https" && !(issuer.Scheme == "http" && loopback && !production)) ||
		(redirect.Scheme != "https" && !(redirect.Scheme == "http" && loopback && !production)) {
		return errors.New("OIDC URLs must use HTTPS except on loopback during development")
	}
	if !strings.EqualFold(issuer.Hostname(), redirect.Hostname()) && issuer.Hostname() == "127.0.0.1" {
		return errors.New("local OIDC issuer and callback must use a consistent loopback hostname")
	}
	return nil
}

func (s *Store) SaveOIDCProvider(ctx context.Context, actorID string, config OIDCProviderConfig, secret string,
	root keyprovider.Provider, requestID string) (OIDCProviderConfig, error) {
	if actorID == "" || requestID == "" || root == nil || config.Issuer == "" || config.ClientID == "" || config.RedirectURL == "" || secret == "" {
		return OIDCProviderConfig{}, errors.New("invalid OIDC configuration update")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return OIDCProviderConfig{}, errors.New("begin OIDC configuration update")
	}
	defer tx.Rollback(context.Background())
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM system_role_bindings b JOIN identities i USING (principal_id)
		WHERE b.principal_id=$1 AND b.role='system_admin' AND i.status='active')`, actorID).Scan(&admin); err != nil || !admin {
		return OIDCProviderConfig{}, errors.New("OIDC configuration is not authorized")
	}
	var version uint32 = 1
	err = tx.QueryRow(ctx, `SELECT config_version FROM oidc_provider_configs WHERE singleton=TRUE FOR UPDATE`).Scan(&version)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return OIDCProviderConfig{}, errors.New("read OIDC configuration version")
	}
	if err == nil {
		version++
	}
	if version == 0 {
		return OIDCProviderConfig{}, errors.New("OIDC configuration version exhausted")
	}
	rootRef := root.ActiveKey()
	var configuredRootID string
	var configuredRootVersion uint32
	if err := tx.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE FOR SHARE`).
		Scan(&configuredRootID, &configuredRootVersion); err != nil || configuredRootID != rootRef.ID || configuredRootVersion != rootRef.Version {
		return OIDCProviderConfig{}, errors.New("configured root key differs from the recorded deployment root")
	}
	childID := fmt.Sprintf("oidc-client-secret-v%d", version)
	wrapContext := cryptography.KeyWrapContext{OrganizationID: SystemOrganization, ParentKeyID: rootRef.ID,
		ParentKeyVersion: rootRef.Version, ChildKeyID: childID, ChildKeyVersion: version, Purpose: "oidc-client-secret"}
	dataKey, err := randomKey()
	if err != nil {
		return OIDCProviderConfig{}, err
	}
	defer clear(dataKey)
	wrappedKey, err := root.Wrap(ctx, rootRef, dataKey, wrapContext)
	if err != nil {
		return OIDCProviderConfig{}, errors.New("wrap OIDC client secret key")
	}
	aad := oidcSecretAAD(config.Issuer, config.ClientID, version)
	nonce, ciphertext, err := cryptography.Seal(dataKey, []byte(secret), aad)
	if err != nil {
		return OIDCProviderConfig{}, errors.New("encrypt OIDC client secret")
	}
	_, err = tx.Exec(ctx, `INSERT INTO oidc_provider_configs
		(singleton,issuer,client_id,redirect_url,config_version,root_key_id,root_key_version,wrapped_data_key,secret_nonce,encrypted_client_secret,configured_by)
		VALUES (TRUE,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (singleton) DO UPDATE SET issuer=EXCLUDED.issuer,client_id=EXCLUDED.client_id,
		redirect_url=EXCLUDED.redirect_url,config_version=EXCLUDED.config_version,root_key_id=EXCLUDED.root_key_id,
		root_key_version=EXCLUDED.root_key_version,wrapped_data_key=EXCLUDED.wrapped_data_key,
		secret_nonce=EXCLUDED.secret_nonce,encrypted_client_secret=EXCLUDED.encrypted_client_secret,
		configured_by=EXCLUDED.configured_by,configured_at=now()`, config.Issuer, config.ClientID, config.RedirectURL,
		version, rootRef.ID, rootRef.Version, wrappedKey, nonce, ciphertext, actorID)
	if err != nil {
		return OIDCProviderConfig{}, errors.New("store encrypted OIDC provider configuration")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{
		Organization: SystemOrganization, ActorType: "human", ActorID: actorID,
		Action: "auth.oidc_provider.configure", ResourceType: "oidc-provider", ResourceID: "primary",
		Outcome: "success", RequestID: requestID,
	}); err != nil {
		return OIDCProviderConfig{}, fmt.Errorf("persist OIDC configuration audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return OIDCProviderConfig{}, errors.New("commit OIDC provider configuration")
	}
	config.Version = version
	return config, nil
}

func (s *Store) LoadOIDCProvider(ctx context.Context, root keyprovider.Provider) (storedOIDCProvider, error) {
	if root == nil {
		return storedOIDCProvider{}, ErrOIDCNotConfigured
	}
	activeRoot := root.ActiveKey()
	var configuredRootID string
	var configuredRootVersion uint32
	if err := s.pool.QueryRow(ctx, `SELECT key_id,key_version FROM root_key_state WHERE singleton=TRUE`).
		Scan(&configuredRootID, &configuredRootVersion); err != nil ||
		configuredRootID != activeRoot.ID || configuredRootVersion != activeRoot.Version {
		return storedOIDCProvider{}, errors.New("configured root key differs from the recorded deployment root")
	}
	var provider storedOIDCProvider
	var rootID string
	var rootVersion, configVersion uint32
	var wrappedKey, nonce, ciphertext []byte
	err := s.pool.QueryRow(ctx, `SELECT issuer,client_id,redirect_url,config_version,root_key_id,root_key_version,
		wrapped_data_key,secret_nonce,encrypted_client_secret FROM oidc_provider_configs WHERE singleton=TRUE`).Scan(
		&provider.Issuer, &provider.ClientID, &provider.RedirectURL, &configVersion, &rootID, &rootVersion,
		&wrappedKey, &nonce, &ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedOIDCProvider{}, ErrOIDCNotConfigured
	}
	if err != nil {
		return storedOIDCProvider{}, errors.New("read OIDC provider configuration")
	}
	rootRef := keyprovider.Reference{ID: rootID, Version: rootVersion}
	wrapContext := cryptography.KeyWrapContext{OrganizationID: SystemOrganization, ParentKeyID: rootID,
		ParentKeyVersion: rootVersion, ChildKeyID: fmt.Sprintf("oidc-client-secret-v%d", configVersion),
		ChildKeyVersion: configVersion, Purpose: "oidc-client-secret"}
	dataKey, err := root.Unwrap(ctx, rootRef, wrappedKey, wrapContext)
	if err != nil {
		return storedOIDCProvider{}, errors.New("unwrap OIDC client secret key")
	}
	defer clear(dataKey)
	secret, err := cryptography.Open(dataKey, nonce, ciphertext, oidcSecretAAD(provider.Issuer, provider.ClientID, configVersion))
	if err != nil {
		return storedOIDCProvider{}, errors.New("decrypt OIDC client secret")
	}
	defer clear(secret)
	provider.Version = configVersion
	provider.ClientSecret = string(secret)
	return provider, nil
}

func (s *Store) OIDCProviderMetadata(ctx context.Context) (OIDCProviderConfig, error) {
	var provider OIDCProviderConfig
	err := s.pool.QueryRow(ctx, `SELECT issuer,client_id,redirect_url,config_version
		FROM oidc_provider_configs WHERE singleton=TRUE`).Scan(&provider.Issuer, &provider.ClientID, &provider.RedirectURL, &provider.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCProviderConfig{}, ErrOIDCNotConfigured
	}
	if err != nil {
		return OIDCProviderConfig{}, errors.New("read OIDC provider metadata")
	}
	return provider, nil
}

func oidcSecretAAD(issuer, clientID string, version uint32) []byte {
	return []byte(fmt.Sprintf("RIVERGATE-OIDC-CLIENT-SECRET\x00%d\x00%s\x00%s", version, issuer, clientID))
}
