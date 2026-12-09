-- Versioned ANUBIS crypto metadata. Existing envelopes remain format 1 and
-- keep their original direct AES-GCM DEK wrapper.
ALTER TABLE secret_versions
    ADD COLUMN crypto_mode TEXT NOT NULL DEFAULT 'classical',
    ADD COLUMN crypto_suite_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN key_wrap_algorithm TEXT NOT NULL DEFAULT 'none',
    ADD COLUMN key_wrap_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN kdf_algorithm TEXT NOT NULL DEFAULT 'none',
    ADD COLUMN kdf_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN kem_algorithm TEXT NOT NULL DEFAULT 'none',
    ADD COLUMN kem_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN kem_ciphertext BYTEA,
    ADD COLUMN wrapped_kem_seed BYTEA;

ALTER TABLE secret_versions
    ADD CONSTRAINT secret_versions_crypto_format_check CHECK (
        (envelope_format = 1 AND crypto_mode = 'classical' AND crypto_suite_version = 0
            AND key_wrap_algorithm = 'none' AND key_wrap_version = 0
            AND kdf_algorithm = 'none' AND kdf_version = 0
            AND kem_algorithm = 'none' AND kem_version = 0
            AND kem_ciphertext IS NULL AND wrapped_kem_seed IS NULL)
        OR
        (envelope_format = 2 AND crypto_suite_version = 1
            AND key_wrap_algorithm = 'AES-256-GCM' AND key_wrap_version = 1
            AND (
                (crypto_mode = 'classical' AND kdf_algorithm = 'none' AND kdf_version = 0
                    AND kem_algorithm = 'none' AND kem_version = 0
                    AND kem_ciphertext IS NULL AND wrapped_kem_seed IS NULL)
                OR
                (crypto_mode IN ('post-quantum', 'hybrid') AND kdf_algorithm = 'HKDF-SHA-256' AND kdf_version = 1
                    AND kem_algorithm = 'ML-KEM-768' AND kem_version = 1
                    AND kem_ciphertext IS NOT NULL AND wrapped_kem_seed IS NOT NULL
                    AND octet_length(kem_ciphertext) = 1088 AND octet_length(wrapped_kem_seed) = 93)
            ))
    );

COMMENT ON COLUMN secret_versions.crypto_mode IS 'Versioned ANUBIS envelope mode: classical, post-quantum, or hybrid.';
COMMENT ON COLUMN secret_versions.wrapped_dek IS 'AES-256-GCM wrapped DEK using the recorded envelope mode and key-derivation metadata.';
COMMENT ON COLUMN secret_versions.kem_ciphertext IS 'ML-KEM-768 encapsulation ciphertext; never a plaintext secret or key.';
COMMENT ON COLUMN secret_versions.wrapped_kem_seed IS 'ML-KEM-768 decapsulation seed wrapped under the recorded project key version.';
