CREATE TABLE root_key_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    key_id TEXT NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE key_hierarchy_rotation_jobs (
    job_id TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('root', 'organization')),
    organization_id TEXT,
    from_key_id TEXT,
    from_key_version INTEGER CHECK (from_key_version > 0),
    to_key_id TEXT NOT NULL,
    to_key_version INTEGER NOT NULL CHECK (to_key_version > 0),
    status TEXT NOT NULL CHECK (status IN ('running', 'completed')),
    processed_count BIGINT NOT NULL DEFAULT 0 CHECK (processed_count >= 0),
    total_count BIGINT NOT NULL CHECK (total_count >= 0),
    created_by TEXT NOT NULL,
    request_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CHECK ((scope = 'root' AND organization_id IS NULL AND from_key_id IS NULL AND from_key_version IS NULL)
        OR (scope = 'organization' AND organization_id IS NOT NULL AND from_key_id IS NOT NULL AND from_key_version IS NOT NULL)),
    CHECK (processed_count <= total_count),
    CHECK ((status = 'running' AND completed_at IS NULL) OR (status = 'completed' AND completed_at IS NOT NULL))
);

CREATE UNIQUE INDEX key_hierarchy_root_rotation_one_running_uq
    ON key_hierarchy_rotation_jobs (scope) WHERE scope = 'root' AND status = 'running';
CREATE UNIQUE INDEX key_hierarchy_org_rotation_one_running_uq
    ON key_hierarchy_rotation_jobs (organization_id) WHERE scope = 'organization' AND status = 'running';
CREATE INDEX key_hierarchy_rotation_pending_idx
    ON key_hierarchy_rotation_jobs (created_at, job_id) WHERE status = 'running';

COMMENT ON TABLE key_hierarchy_rotation_jobs IS 'Durable root and organization key rewrap jobs. Jobs contain only references, counters, and cursors.';
