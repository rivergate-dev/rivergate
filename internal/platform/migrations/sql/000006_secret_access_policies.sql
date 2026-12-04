ALTER TABLE policy_bindings
    DROP CONSTRAINT policy_bindings_scope_type_check;

ALTER TABLE policy_bindings
    ADD CONSTRAINT policy_bindings_scope_type_check
    CHECK (scope_type IN ('organization', 'project', 'environment', 'secret'));

CREATE UNIQUE INDEX environments_org_id_uq ON environments (organization_id, environment_id);
CREATE UNIQUE INDEX secrets_org_id_uq ON secrets (organization_id, secret_id);

COMMENT ON COLUMN policy_bindings.scope_type IS
    'Authorization bindings inherit from organization through project, environment, and secret scopes.';
