ALTER TABLE identities
    ADD COLUMN identity_type TEXT NOT NULL DEFAULT 'human'
        CHECK (identity_type IN ('human', 'machine'));

-- Machine membership is only an organization association. Authorization is
-- granted separately with narrow project/environment/secret policy bindings.
ALTER TABLE organization_memberships
    DROP CONSTRAINT organization_memberships_role_check;
ALTER TABLE organization_memberships
    ADD CONSTRAINT organization_memberships_role_check
        CHECK (role IN ('owner', 'admin', 'developer', 'secret_reader', 'auditor', 'operator', 'machine'));

CREATE TABLE workload_clusters (
    cluster_id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL UNIQUE,
    jwks_url TEXT NOT NULL,
    audience TEXT NOT NULL,
    config_version INTEGER NOT NULL DEFAULT 1 CHECK (config_version > 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    configured_by TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (length(cluster_id) BETWEEN 1 AND 128),
    CHECK (length(issuer) BETWEEN 1 AND 2048),
    CHECK (length(jwks_url) BETWEEN 1 AND 2048),
    CHECK (length(audience) BETWEEN 1 AND 512)
);

CREATE TABLE workload_identity_mappings (
    mapping_id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL REFERENCES workload_clusters(cluster_id),
    namespace TEXT NOT NULL,
    service_account_name TEXT NOT NULL,
    service_account_uid TEXT NOT NULL,
    principal_id TEXT NOT NULL UNIQUE REFERENCES identities(principal_id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cluster_id, namespace, service_account_uid),
    CHECK (length(namespace) BETWEEN 1 AND 253),
    CHECK (length(service_account_name) BETWEEN 1 AND 253),
    CHECK (length(service_account_uid) BETWEEN 1 AND 256)
);

CREATE TABLE workload_access_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    mapping_id TEXT NOT NULL REFERENCES workload_identity_mappings(mapping_id),
    principal_id TEXT NOT NULL REFERENCES identities(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes 5 seconds')
);

CREATE INDEX workload_access_tokens_expiry_idx
    ON workload_access_tokens (expires_at) WHERE revoked_at IS NULL;
CREATE INDEX workload_access_tokens_created_idx ON workload_access_tokens (created_at);
CREATE INDEX workload_access_tokens_mapping_idx
    ON workload_access_tokens (mapping_id, expires_at DESC) WHERE revoked_at IS NULL;

COMMENT ON TABLE workload_clusters IS 'Explicitly trusted Kubernetes token issuers and JWKS endpoints; direct JWT validation only.';
COMMENT ON TABLE workload_identity_mappings IS 'Exact cluster/namespace/ServiceAccount UID mapping to a Rivergate machine principal.';
COMMENT ON TABLE workload_access_tokens IS 'Five-minute opaque workload tokens; only SHA-256 verifiers are stored.';
