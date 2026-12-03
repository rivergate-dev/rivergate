CREATE TABLE key_records (
    key_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT,
    key_type TEXT NOT NULL CHECK (key_type IN ('organization_kek', 'project_key')),
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'retained', 'revoked')),
    parent_key_id TEXT NOT NULL,
    parent_key_version INTEGER NOT NULL CHECK (parent_key_version > 0),
    wrapping_algorithm TEXT NOT NULL CHECK (wrapping_algorithm = 'AES-256-GCM'),
    wrapped_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (key_type = 'organization_kek' AND project_id IS NULL)
        OR (key_type = 'project_key' AND project_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX key_records_org_version_uq
    ON key_records (organization_id, key_version)
    WHERE key_type = 'organization_kek';
CREATE UNIQUE INDEX key_records_project_version_uq
    ON key_records (organization_id, project_id, key_version)
    WHERE key_type = 'project_key';
CREATE UNIQUE INDEX key_records_one_active_org_uq
    ON key_records (organization_id)
    WHERE key_type = 'organization_kek' AND status = 'active';
CREATE UNIQUE INDEX key_records_one_active_project_uq
    ON key_records (organization_id, project_id)
    WHERE key_type = 'project_key' AND status = 'active';
CREATE INDEX key_records_parent_idx ON key_records (parent_key_id, parent_key_version);

COMMENT ON TABLE key_records IS 'Wrapped organization KEKs and project keys. Raw key bytes are never stored in PostgreSQL or Redis.';
COMMENT ON COLUMN key_records.parent_key_id IS 'Root provider reference for organization KEKs; organization key record ID for project keys.';
