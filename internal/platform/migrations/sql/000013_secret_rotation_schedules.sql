CREATE TABLE secret_rotation_policies (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds BETWEEN 3600 AND 31536000),
    next_rotation_at TIMESTAMPTZ NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, environment_id, secret_id),
    FOREIGN KEY (organization_id, project_id, environment_id, secret_id)
        REFERENCES secrets(organization_id, project_id, environment_id, secret_id)
);

CREATE INDEX secret_rotation_policy_due_idx
    ON secret_rotation_policies (next_rotation_at, organization_id, project_id, environment_id, secret_id)
    WHERE enabled = TRUE;

CREATE TABLE secret_rotation_requests (
    rotation_request_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'cancelled')),
    completed_version_number INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, project_id, environment_id, secret_id)
        REFERENCES secrets(organization_id, project_id, environment_id, secret_id),
    CHECK ((status = 'completed' AND completed_version_number IS NOT NULL AND completed_at IS NOT NULL)
        OR (status <> 'completed' AND completed_version_number IS NULL AND completed_at IS NULL))
);

CREATE UNIQUE INDEX secret_rotation_one_pending_request_uq
    ON secret_rotation_requests (organization_id, project_id, environment_id, secret_id)
    WHERE status = 'pending';
CREATE INDEX secret_rotation_request_history_idx
    ON secret_rotation_requests (organization_id, project_id, environment_id, secret_id, created_at DESC);

COMMENT ON TABLE secret_rotation_policies IS 'Schedules durable requests for replacing a stored secret value; it does not change external credentials.';
COMMENT ON TABLE secret_rotation_requests IS 'Auditable requests to publish a new secret version, containing no secret material.';
