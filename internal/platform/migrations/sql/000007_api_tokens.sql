CREATE TABLE api_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX api_tokens_principal_idx ON api_tokens (principal_id, created_at DESC);
CREATE INDEX api_tokens_expiry_idx ON api_tokens (expires_at) WHERE revoked_at IS NULL;

COMMENT ON TABLE api_tokens IS 'Opaque Rivergate API bearer token verifiers. Raw token values are returned once and never stored.';
