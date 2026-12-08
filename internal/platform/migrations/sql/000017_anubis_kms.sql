CREATE TABLE anubis_kms_keys (
    key_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('enabled', 'disabled', 'destroyed')),
    active_version INTEGER NOT NULL CHECK (active_version > 0),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    UNIQUE (organization_id, project_id, name)
);

CREATE TABLE anubis_kms_key_versions (
    key_id TEXT NOT NULL REFERENCES anubis_kms_keys(key_id),
    version INTEGER NOT NULL CHECK (version > 0),
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'retained', 'destroyed')),
    project_key_id TEXT NOT NULL REFERENCES key_records(key_id),
    project_key_version INTEGER NOT NULL CHECK (project_key_version > 0),
    wrapped_key BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    destroyed_at TIMESTAMPTZ,
    PRIMARY KEY (key_id, version),
    CHECK ((status = 'destroyed' AND wrapped_key IS NULL AND destroyed_at IS NOT NULL)
        OR (status <> 'destroyed' AND wrapped_key IS NOT NULL AND destroyed_at IS NULL))
);

CREATE INDEX anubis_kms_scope_idx ON anubis_kms_keys (organization_id, project_id, name);
CREATE UNIQUE INDEX anubis_kms_one_active_version_uq ON anubis_kms_key_versions (key_id) WHERE status='active';
CREATE INDEX anubis_kms_versions_parent_idx ON anubis_kms_key_versions (project_key_id, project_key_version)
    WHERE status <> 'destroyed';

COMMENT ON TABLE anubis_kms_keys IS 'Customer-managed logical KMS keys. Key material exists only as project-key-wrapped versions.';
COMMENT ON TABLE anubis_kms_key_versions IS 'Versioned wrapped KMS key material; destroyed versions retain only tombstone metadata.';
