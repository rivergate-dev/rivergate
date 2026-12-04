CREATE TABLE project_key_rotation_jobs (
    job_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    from_key_id TEXT NOT NULL,
    from_key_version INTEGER NOT NULL CHECK (from_key_version > 0),
    to_key_id TEXT NOT NULL,
    to_key_version INTEGER NOT NULL CHECK (to_key_version > 0),
    status TEXT NOT NULL CHECK (status IN ('running', 'completed')),
    cursor_environment_id TEXT NOT NULL DEFAULT '',
    cursor_secret_id TEXT NOT NULL DEFAULT '',
    cursor_version_number INTEGER NOT NULL DEFAULT 0 CHECK (cursor_version_number >= 0),
    processed_count BIGINT NOT NULL DEFAULT 0 CHECK (processed_count >= 0),
    total_count BIGINT NOT NULL CHECK (total_count >= 0),
    created_by TEXT NOT NULL,
    request_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, project_id),
    FOREIGN KEY (from_key_id) REFERENCES key_records(key_id),
    FOREIGN KEY (to_key_id) REFERENCES key_records(key_id),
    CHECK (processed_count <= total_count),
    CHECK ((status = 'running' AND completed_at IS NULL) OR (status = 'completed' AND completed_at IS NOT NULL))
);

CREATE UNIQUE INDEX project_key_rotation_one_running_uq
    ON project_key_rotation_jobs (organization_id, project_id)
    WHERE status = 'running';
CREATE INDEX project_key_rotation_pending_idx
    ON project_key_rotation_jobs (created_at, job_id)
    WHERE status = 'running';

COMMENT ON TABLE project_key_rotation_jobs IS 'Durable project-key DEK rewrap jobs. Job state contains identifiers and counters only; no key bytes or secret values.';
