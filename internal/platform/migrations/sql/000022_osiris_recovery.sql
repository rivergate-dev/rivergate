CREATE TABLE osiris_backup_jobs (
    job_id TEXT PRIMARY KEY,
    job_type TEXT NOT NULL CHECK (job_type IN ('backup', 'verify', 'restore_test')),
    backup_id TEXT,
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    error_code TEXT,
    result JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);
CREATE INDEX osiris_backup_jobs_queue_idx ON osiris_backup_jobs (created_at) WHERE status='queued';
CREATE INDEX osiris_backup_jobs_recent_idx ON osiris_backup_jobs (created_at DESC);
CREATE UNIQUE INDEX osiris_one_active_backup_job_uq ON osiris_backup_jobs (job_type)
    WHERE job_type='backup' AND status IN ('queued','running');

CREATE TABLE osiris_backups (
    backup_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL UNIQUE REFERENCES osiris_backup_jobs(job_id),
    status TEXT NOT NULL CHECK (status IN ('ready', 'missing', 'corrupt')),
    database_file TEXT NOT NULL,
    config_file TEXT NOT NULL,
    manifest JSONB NOT NULL,
    encrypted_bytes BIGINT NOT NULL CHECK (encrypted_bytes >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at TIMESTAMPTZ
);
CREATE INDEX osiris_backups_recent_idx ON osiris_backups (created_at DESC);

CREATE TABLE osiris_restore_exercises (
    exercise_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL UNIQUE REFERENCES osiris_backup_jobs(job_id),
    backup_id TEXT NOT NULL REFERENCES osiris_backups(backup_id),
    target_database TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'passed', 'failed')),
    report JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX osiris_restore_exercises_recent_idx ON osiris_restore_exercises (started_at DESC);
