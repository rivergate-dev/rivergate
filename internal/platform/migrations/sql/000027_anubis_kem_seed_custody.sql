-- Move new ML-KEM seed wraps to the organization KEK boundary. Legacy suite 1
-- envelopes retain their project-key reference until project rotation rewrites
-- them; suite 2 uses independent project and KEM-derived wraps in hybrid mode.
ALTER TABLE secret_versions
    ADD COLUMN kem_seed_key_type TEXT,
    ADD COLUMN kem_seed_key_id TEXT,
    ADD COLUMN kem_seed_key_version INTEGER;

UPDATE secret_versions
SET kem_seed_key_type='project_key',
    kem_seed_key_id=project_key_id,
    kem_seed_key_version=project_key_version
WHERE envelope_format=2 AND crypto_suite_version=1
  AND crypto_mode IN ('post-quantum','hybrid');

ALTER TABLE secret_versions
    DROP CONSTRAINT secret_versions_crypto_format_check,
    DROP CONSTRAINT secret_versions_wrapped_dek_check;

ALTER TABLE secret_versions
    ADD CONSTRAINT secret_versions_wrapped_dek_check CHECK (
        (envelope_format=2 AND crypto_suite_version=2 AND crypto_mode='hybrid'
            AND octet_length(wrapped_dek)=90)
        OR ((envelope_format=1 OR crypto_suite_version=1 OR crypto_mode<>'hybrid')
            AND octet_length(wrapped_dek)=61)
    ),
    ADD CONSTRAINT secret_versions_crypto_format_check CHECK (
        (envelope_format=1 AND crypto_mode='classical' AND crypto_suite_version=0
            AND key_wrap_algorithm='none' AND key_wrap_version=0
            AND kdf_algorithm='none' AND kdf_version=0
            AND kem_algorithm='none' AND kem_version=0
            AND kem_ciphertext IS NULL AND wrapped_kem_seed IS NULL
            AND kem_seed_key_type IS NULL AND kem_seed_key_id IS NULL AND kem_seed_key_version IS NULL)
        OR
        (envelope_format=2 AND crypto_suite_version IN (1,2)
            AND key_wrap_algorithm='AES-256-GCM' AND key_wrap_version=1
            AND (
                (crypto_mode='classical' AND kdf_algorithm='none' AND kdf_version=0
                    AND kem_algorithm='none' AND kem_version=0
                    AND kem_ciphertext IS NULL AND wrapped_kem_seed IS NULL
                    AND kem_seed_key_type IS NULL AND kem_seed_key_id IS NULL AND kem_seed_key_version IS NULL)
                OR
                (crypto_mode IN ('post-quantum','hybrid') AND kdf_algorithm='HKDF-SHA-256' AND kdf_version=1
                    AND kem_algorithm='ML-KEM-768' AND kem_version=1
                    AND kem_ciphertext IS NOT NULL AND octet_length(kem_ciphertext)=1088
                    AND wrapped_kem_seed IS NOT NULL AND octet_length(wrapped_kem_seed)=93
                    AND (
                        (crypto_suite_version=1 AND kem_seed_key_type='project_key'
                            AND kem_seed_key_id=project_key_id AND kem_seed_key_version=project_key_version)
                        OR
                        (crypto_suite_version=2 AND kem_seed_key_type='organization_kek'
                            AND kem_seed_key_id IS NOT NULL AND kem_seed_key_version>0)
                    ))
            ))
    );

COMMENT ON COLUMN secret_versions.wrapped_kem_seed IS 'ML-KEM-768 decapsulation seed wrapped under the referenced project key or organization KEK according to crypto_suite_version.';
COMMENT ON COLUMN secret_versions.kem_seed_key_type IS 'Key custody boundary protecting the ML-KEM seed; suite 2 uses the organization KEK.';
