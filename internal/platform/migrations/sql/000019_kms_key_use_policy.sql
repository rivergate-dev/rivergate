ALTER TABLE policy_bindings DROP CONSTRAINT policy_bindings_role_check;
ALTER TABLE policy_bindings ADD CONSTRAINT policy_bindings_role_check
    CHECK (role IN ('owner', 'admin', 'developer', 'secret_reader', 'auditor', 'operator', 'key_user'));
