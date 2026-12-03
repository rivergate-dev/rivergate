CREATE TABLE projects (
    organization_id TEXT NOT NULL REFERENCES organizations(organization_id),
    project_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id),
    UNIQUE (organization_id, slug)
);

CREATE TABLE environments (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, environment_id),
    UNIQUE (organization_id, project_id, slug),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id)
);

CREATE TABLE secrets (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    secret_type TEXT NOT NULL CHECK (secret_type IN ('generic', 'database', 'api_key', 'password', 'certificate', 'json')),
    tags TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ,
    current_version_number INTEGER,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleted')),
    created_by TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    PRIMARY KEY (organization_id, project_id, environment_id, secret_id),
    UNIQUE (organization_id, project_id, environment_id, name),
    FOREIGN KEY (organization_id, project_id, environment_id)
        REFERENCES environments(organization_id, project_id, environment_id),
    CHECK ((status = 'active' AND deleted_at IS NULL) OR (status = 'deleted' AND deleted_at IS NOT NULL))
);
CREATE INDEX secrets_listing_idx
    ON secrets (organization_id, project_id, environment_id, secret_id)
    WHERE status = 'active';

CREATE TABLE secret_versions (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    version_number INTEGER NOT NULL CHECK (version_number > 0),
    version_id TEXT NOT NULL,
    envelope_format SMALLINT NOT NULL CHECK (envelope_format > 0),
    aad_version SMALLINT NOT NULL CHECK (aad_version > 0),
    algorithm TEXT NOT NULL CHECK (algorithm = 'AES-256-GCM'),
    project_key_id TEXT NOT NULL,
    project_key_version INTEGER NOT NULL CHECK (project_key_version > 0),
    dek_id TEXT NOT NULL,
    dek_version INTEGER NOT NULL CHECK (dek_version > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 1048592),
    wrapped_dek BYTEA NOT NULL CHECK (octet_length(wrapped_dek) = 61),
    created_by TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, environment_id, secret_id, version_number),
    UNIQUE (organization_id, project_id, environment_id, secret_id, version_id),
    FOREIGN KEY (organization_id, project_id, environment_id, secret_id)
        REFERENCES secrets(organization_id, project_id, environment_id, secret_id)
);

ALTER TABLE secrets ADD CONSTRAINT secrets_current_version_fk
    FOREIGN KEY (organization_id, project_id, environment_id, secret_id, current_version_number)
    REFERENCES secret_versions(organization_id, project_id, environment_id, secret_id, version_number)
    DEFERRABLE INITIALLY DEFERRED;

CREATE INDEX secret_versions_history_idx
    ON secret_versions (organization_id, project_id, environment_id, secret_id, version_number DESC);

COMMENT ON TABLE secret_versions IS 'Immutable version envelopes only; secret plaintext is never persisted.';
COMMENT ON COLUMN secret_versions.wrapped_dek IS 'AES-256-GCM wrapped per-version DEK under the recorded project key version.';
