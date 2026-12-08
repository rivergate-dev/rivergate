CREATE TABLE anubis_certificate_signing_keys (
    key_id TEXT PRIMARY KEY,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    key_algorithm TEXT NOT NULL CHECK (key_algorithm IN ('ECDSA_P256')),
    key_purpose TEXT NOT NULL CHECK (key_purpose IN ('ca_signing', 'acme_account')),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'destroyed')),
    project_key_id TEXT NOT NULL REFERENCES key_records(key_id),
    project_key_version INTEGER NOT NULL CHECK (project_key_version > 0),
    wrapped_dek BYTEA,
    private_key_nonce BYTEA,
    encrypted_private_key BYTEA,
    public_key_der BYTEA NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    destroyed_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    UNIQUE (key_id, key_version),
    UNIQUE (organization_id, project_id, key_id, key_version),
    CHECK ((status = 'destroyed' AND wrapped_dek IS NULL AND private_key_nonce IS NULL
        AND encrypted_private_key IS NULL AND destroyed_at IS NOT NULL)
        OR (status <> 'destroyed' AND wrapped_dek IS NOT NULL AND private_key_nonce IS NOT NULL
        AND encrypted_private_key IS NOT NULL AND destroyed_at IS NULL))
);
CREATE INDEX anubis_certificate_signing_keys_project_idx
    ON anubis_certificate_signing_keys (organization_id, project_id, status);
CREATE INDEX anubis_certificate_signing_keys_parent_idx
    ON anubis_certificate_signing_keys (project_key_id, project_key_version) WHERE status <> 'destroyed';

CREATE TABLE horus_certificate_authorities (
    ca_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    parent_ca_id TEXT,
    key_id TEXT,
    key_version INTEGER CHECK (key_version > 0),
    name TEXT NOT NULL,
    ca_type TEXT NOT NULL CHECK (ca_type IN ('root', 'intermediate', 'external')),
    certificate_der BYTEA NOT NULL,
    signing_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    path_length INTEGER CHECK (path_length >= 0),
    crl_number BIGINT NOT NULL DEFAULT 0 CHECK (crl_number >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked', 'destroyed')),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    FOREIGN KEY (organization_id, project_id, key_id, key_version)
        REFERENCES anubis_certificate_signing_keys(organization_id, project_id, key_id, key_version),
    FOREIGN KEY (organization_id, project_id, parent_ca_id)
        REFERENCES horus_certificate_authorities(organization_id, project_id, ca_id),
    UNIQUE (organization_id, project_id, ca_id),
    UNIQUE (organization_id, project_id, name),
    CHECK ((ca_type='external' AND key_id IS NULL AND key_version IS NULL)
        OR (ca_type<>'external' AND key_id IS NOT NULL AND key_version IS NOT NULL))
);
CREATE INDEX horus_ca_project_idx ON horus_certificate_authorities (organization_id, project_id, created_at DESC);

CREATE TABLE horus_certificates (
    certificate_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    ca_id TEXT NOT NULL REFERENCES horus_certificate_authorities(ca_id),
    serial_number TEXT NOT NULL,
    certificate_der BYTEA NOT NULL,
    certificate_chain_der BYTEA[] NOT NULL DEFAULT '{}',
    subject JSONB NOT NULL,
    dns_names JSONB NOT NULL DEFAULT '[]'::jsonb,
    ip_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    email_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    purpose TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired', 'superseded')),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason INTEGER,
    supersedes_certificate_id TEXT REFERENCES horus_certificates(certificate_id),
    provenance TEXT NOT NULL DEFAULT 'internal' CHECK (provenance IN ('internal', 'kubernetes', 'acme', 'external')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id, ca_id)
        REFERENCES horus_certificate_authorities(organization_id, project_id, ca_id),
    UNIQUE (ca_id, serial_number),
    CHECK (not_after > not_before),
    CHECK (revocation_reason IS NULL OR revocation_reason BETWEEN 0 AND 10 AND revocation_reason <> 7),
    CHECK ((status = 'revoked' AND revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
        OR (status <> 'revoked' AND revoked_at IS NULL AND revocation_reason IS NULL))
);
CREATE INDEX horus_certificate_expiry_idx ON horus_certificates (organization_id, project_id, not_after)
    WHERE status = 'active';
CREATE INDEX horus_certificate_revocation_idx ON horus_certificates (ca_id, status, serial_number);

CREATE TABLE horus_crls (
    ca_id TEXT PRIMARY KEY REFERENCES horus_certificate_authorities(ca_id),
    crl_der BYTEA NOT NULL,
    this_update TIMESTAMPTZ NOT NULL,
    next_update TIMESTAMPTZ NOT NULL,
    crl_number BIGINT NOT NULL CHECK (crl_number > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (next_update > this_update)
);

CREATE TABLE horus_acme_accounts (
    account_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    directory_url TEXT NOT NULL,
    key_id TEXT NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    account_url TEXT NOT NULL,
    contact JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    FOREIGN KEY (organization_id, project_id, key_id, key_version)
        REFERENCES anubis_certificate_signing_keys(organization_id, project_id, key_id, key_version)
);

ALTER TABLE horus_certificates
    ADD COLUMN acme_account_id TEXT REFERENCES horus_acme_accounts(account_id),
    ADD COLUMN acme_certificate_url TEXT;

CREATE TABLE horus_dns_providers (
    provider_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('cloudflare')),
    zone_id TEXT NOT NULL,
    zone_name TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    FOREIGN KEY (organization_id, project_id, environment_id) REFERENCES environments(organization_id, project_id, environment_id),
    FOREIGN KEY (organization_id, project_id, environment_id, secret_id)
        REFERENCES secrets(organization_id, project_id, environment_id, secret_id),
    UNIQUE (organization_id, project_id, name)
);

ALTER TABLE project_key_rotation_jobs
    DROP CONSTRAINT project_key_rotation_jobs_cursor_kind_check;
ALTER TABLE project_key_rotation_jobs
    ADD CONSTRAINT project_key_rotation_jobs_cursor_kind_check
        CHECK (cursor_kind IN ('secrets', 'kms', 'certificate_keys'));
ALTER TABLE project_key_rotation_jobs
    ADD COLUMN cursor_certificate_key_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN cursor_certificate_key_version INTEGER NOT NULL DEFAULT 0 CHECK (cursor_certificate_key_version >= 0);

ALTER TABLE policy_bindings DROP CONSTRAINT policy_bindings_role_check;
ALTER TABLE policy_bindings ADD CONSTRAINT policy_bindings_role_check
    CHECK (role IN ('owner', 'admin', 'developer', 'secret_reader', 'auditor', 'operator', 'key_user',
        'certificate_manager', 'certificate_issuer', 'certificate_reader'));

COMMENT ON TABLE anubis_certificate_signing_keys IS
    'ANUBIS-owned software-backed CA signing keys; PKCS#8 is AES-GCM encrypted and its DEK is wrapped by the project key.';
COMMENT ON TABLE horus_certificate_authorities IS
    'HORUS CA inventory contains public certificates and opaque ANUBIS signing-key references only.';
COMMENT ON TABLE horus_certificates IS
    'HORUS public certificate inventory and revocation state; private leaf keys and CA private keys are not stored.';
