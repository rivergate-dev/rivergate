CREATE TABLE audit_heads (
    organization_id TEXT PRIMARY KEY,
    last_sequence BIGINT NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    last_hash BYTEA NOT NULL DEFAULT decode(repeat('00', 32), 'hex') CHECK (octet_length(last_hash) = 32),
    checkpointed_sequence BIGINT NOT NULL DEFAULT 0 CHECK (checkpointed_sequence >= 0 AND checkpointed_sequence <= last_sequence),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    event_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    request_id TEXT NOT NULL,
    source_ip INET,
    occurred_at TIMESTAMPTZ NOT NULL,
    previous_hash BYTEA NOT NULL CHECK (octet_length(previous_hash) = 32),
    event_hash BYTEA NOT NULL CHECK (octet_length(event_hash) = 32),
    canonical_event BYTEA NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, sequence)
);
CREATE INDEX audit_events_org_time_idx ON audit_events (organization_id, occurred_at DESC);
CREATE INDEX audit_events_request_idx ON audit_events (request_id);

CREATE TABLE audit_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    head_hash BYTEA NOT NULL CHECK (octet_length(head_hash) = 32),
    format_version SMALLINT NOT NULL CHECK (format_version > 0),
    hash_algorithm TEXT NOT NULL CHECK (hash_algorithm = 'SHA-256'),
    signature_algorithm TEXT NOT NULL CHECK (signature_algorithm = 'Ed25519'),
    signer_key_id TEXT NOT NULL,
    signed_at TIMESTAMPTZ NOT NULL,
    canonical_checkpoint BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, sequence)
);

-- These triggers guard against routine application mistakes. PostgreSQL owners and
-- superusers can disable triggers; external signed checkpoint retention is needed
-- to detect privileged rewriting or deletion of the database history.
CREATE FUNCTION reject_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit records are append-only';
END;
$$;
CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
CREATE TRIGGER audit_checkpoints_append_only
    BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();

COMMENT ON TABLE audit_events IS 'Append-only security audit events with per-organization SHA-256 hash chaining. Hash chaining alone does not guarantee immutability.';
COMMENT ON TABLE audit_checkpoints IS 'Periodic Ed25519-signed audit head checkpoints. Private signing keys are held outside PostgreSQL and Redis.';
