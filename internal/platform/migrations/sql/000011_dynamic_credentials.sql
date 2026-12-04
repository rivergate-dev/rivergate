ALTER TABLE key_records
    ADD CONSTRAINT key_records_org_key_ref_uq UNIQUE (organization_id, key_id, key_version);

CREATE TABLE dynamic_credential_providers (
    provider_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    provider_type TEXT NOT NULL CHECK (provider_type = 'postgresql'),
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    target_database TEXT NOT NULL,
    config_version INTEGER NOT NULL CHECK (config_version > 0),
    organization_key_id TEXT NOT NULL,
    organization_key_version INTEGER NOT NULL CHECK (organization_key_version > 0),
    wrapped_data_key BYTEA NOT NULL,
    config_nonce BYTEA NOT NULL CHECK (octet_length(config_nonce) = 12),
    encrypted_config BYTEA NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    configured_by TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, project_id, provider_id),
    FOREIGN KEY (organization_id, organization_key_id, organization_key_version)
        REFERENCES key_records(organization_id, key_id, key_version),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id)
);

CREATE TABLE dynamic_secret_leases (
    lease_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    status TEXT NOT NULL CHECK (status IN ('provisioning', 'active', 'renewing', 'revoke_pending', 'revoked', 'expired', 'failed')),
    idempotency_key_hash BYTEA NOT NULL CHECK (octet_length(idempotency_key_hash) = 32),
    request_fingerprint BYTEA NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    worker_token TEXT,
    worker_lease_until TIMESTAMPTZ,
    last_error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (organization_id, project_id, principal_id, idempotency_key_hash),
    FOREIGN KEY (organization_id, project_id, provider_id)
        REFERENCES dynamic_credential_providers(organization_id, project_id, provider_id),
    CHECK ((worker_token IS NULL) = (worker_lease_until IS NULL)),
    CHECK ((status IN ('revoked', 'expired') AND revoked_at IS NOT NULL) OR
           (status NOT IN ('revoked', 'expired') AND revoked_at IS NULL))
);

CREATE INDEX dynamic_secret_leases_expiry_idx
    ON dynamic_secret_leases (expires_at, lease_id) WHERE status = 'active';
CREATE INDEX dynamic_secret_leases_retry_idx
    ON dynamic_secret_leases (next_attempt_at, lease_id)
    WHERE status IN ('provisioning', 'renewing', 'revoke_pending');

CREATE TABLE dynamic_credential_operations (
    lease_id TEXT NOT NULL REFERENCES dynamic_secret_leases(lease_id),
    idempotency_key_hash BYTEA NOT NULL CHECK (octet_length(idempotency_key_hash) = 32),
    operation TEXT NOT NULL CHECK (operation IN ('renew', 'revoke')),
    request_fingerprint BYTEA NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (lease_id, idempotency_key_hash)
);

COMMENT ON TABLE dynamic_credential_providers IS 'Provider metadata and organization-KEK-wrapped encrypted connection configuration; connection credentials are never stored in plaintext.';
COMMENT ON TABLE dynamic_secret_leases IS 'Dynamic credential lifecycle metadata only; generated database passwords are never stored here.';
COMMENT ON TABLE dynamic_credential_operations IS 'Idempotency fingerprints for lease renewal and revocation; contains no credential material.';
