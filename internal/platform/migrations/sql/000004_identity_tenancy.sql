CREATE TABLE identities (
    principal_id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE organizations (
    organization_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

-- Existing key records are retained during upgrade; the NOT VALID constraint
-- enforces organization ownership on every new or updated key row.
ALTER TABLE key_records ADD CONSTRAINT key_records_organization_fk
    FOREIGN KEY (organization_id) REFERENCES organizations(organization_id) NOT VALID;

CREATE TABLE organization_memberships (
    organization_id TEXT NOT NULL REFERENCES organizations(organization_id),
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'secret_reader', 'auditor', 'operator')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, principal_id)
);
CREATE INDEX organization_memberships_principal_idx
    ON organization_memberships (principal_id, organization_id) WHERE status = 'active';

CREATE TABLE system_role_bindings (
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    role TEXT NOT NULL CHECK (role IN ('system_admin')),
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by TEXT NOT NULL,
    PRIMARY KEY (principal_id, role)
);

CREATE TABLE policy_bindings (
    binding_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(organization_id),
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    scope_type TEXT NOT NULL CHECK (scope_type IN ('organization', 'project', 'environment')),
    scope_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'secret_reader', 'auditor', 'operator')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, principal_id, scope_type, scope_id, role)
);
CREATE INDEX policy_bindings_lookup_idx
    ON policy_bindings (organization_id, principal_id, scope_type, scope_id) WHERE status = 'active';

CREATE TABLE auth_sessions (
    session_hash BYTEA PRIMARY KEY CHECK (octet_length(session_hash) = 32),
    csrf_hash BYTEA NOT NULL CHECK (octet_length(csrf_hash) = 32),
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);
CREATE INDEX auth_sessions_principal_idx ON auth_sessions (principal_id, expires_at DESC);
CREATE INDEX auth_sessions_expiry_idx ON auth_sessions (expires_at) WHERE revoked_at IS NULL;

CREATE TABLE bootstrap_credentials (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    consumed_at TIMESTAMPTZ,
    consumed_by TEXT REFERENCES identities(principal_id)
);

COMMENT ON TABLE identities IS 'Human identities keyed by exact OIDC issuer and subject; email is mutable display metadata.';
COMMENT ON TABLE auth_sessions IS 'Opaque browser sessions. Only SHA-256 verifiers and CSRF verifiers are stored.';
COMMENT ON TABLE bootstrap_credentials IS 'One-time bootstrap verifier. The raw credential is delivered out of band and never persisted.';
COMMENT ON TABLE system_role_bindings IS 'System administration roles do not imply organization membership or secret-value permissions.';
