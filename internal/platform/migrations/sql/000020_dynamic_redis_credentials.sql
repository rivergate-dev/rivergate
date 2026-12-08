ALTER TABLE dynamic_credential_providers
    DROP CONSTRAINT dynamic_credential_providers_provider_type_check,
    ADD CONSTRAINT dynamic_credential_providers_provider_type_check
        CHECK (provider_type IN ('postgresql', 'redis'));

COMMENT ON COLUMN dynamic_credential_providers.provider_type IS
    'Provider adapter used for short-lived credentials; provider configuration remains organization-KEK-wrapped.';
