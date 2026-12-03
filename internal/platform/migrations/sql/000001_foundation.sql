CREATE TABLE system_metadata (
    name TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE system_metadata IS 'Non-secret installation metadata. Never store credentials, keys, or secret values here.';
