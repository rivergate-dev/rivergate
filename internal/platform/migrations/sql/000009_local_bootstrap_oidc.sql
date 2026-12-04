CREATE TABLE local_credentials (
    principal_id TEXT PRIMARY KEY REFERENCES identities(principal_id),
    password_hash TEXT NOT NULL,
    password_change_required BOOLEAN NOT NULL DEFAULT TRUE,
    login_disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    password_changed_at TIMESTAMPTZ
);

CREATE TABLE local_bootstrap_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    principal_id TEXT NOT NULL REFERENCES local_credentials(principal_id),
    oidc_admin_verified_at TIMESTAMPTZ,
    recovery_active_until TIMESTAMPTZ,
    recovery_activated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE oidc_provider_configs (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_url TEXT NOT NULL,
    config_version INTEGER NOT NULL CHECK (config_version > 0),
    root_key_id TEXT NOT NULL,
    root_key_version INTEGER NOT NULL CHECK (root_key_version > 0),
    wrapped_data_key BYTEA NOT NULL,
    secret_nonce BYTEA NOT NULL CHECK (octet_length(secret_nonce) = 12),
    encrypted_client_secret BYTEA NOT NULL,
    configured_by TEXT NOT NULL REFERENCES identities(principal_id),
    configured_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE local_login_limits (
    limit_key BYTEA PRIMARY KEY CHECK (octet_length(limit_key) = 32),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE local_credentials IS 'Single bootstrap administrator Argon2id verifier; no plaintext password.';
COMMENT ON TABLE oidc_provider_configs IS 'Single OIDC provider; its client secret is AES-GCM encrypted under a wrapped DEK.';
COMMENT ON TABLE local_bootstrap_state IS 'Bootstrap/OIDC handoff and bounded recovery activation state.';
