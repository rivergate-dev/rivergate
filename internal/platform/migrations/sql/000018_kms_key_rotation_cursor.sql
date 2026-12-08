ALTER TABLE project_key_rotation_jobs
    ADD COLUMN cursor_kind TEXT NOT NULL DEFAULT 'secrets' CHECK (cursor_kind IN ('secrets', 'kms')),
    ADD COLUMN cursor_kms_key_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN cursor_kms_version INTEGER NOT NULL DEFAULT 0 CHECK (cursor_kms_version >= 0);

COMMENT ON TABLE project_key_rotation_jobs IS 'Durable bounded rewrap jobs for secret DEKs and customer-managed KMS key versions. Job state contains identifiers and counters only; no key bytes or secret values.';
