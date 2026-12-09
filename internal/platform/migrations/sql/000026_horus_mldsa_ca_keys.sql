ALTER TABLE anubis_certificate_signing_keys
    DROP CONSTRAINT anubis_certificate_signing_keys_key_algorithm_check;

ALTER TABLE anubis_certificate_signing_keys
    ADD CONSTRAINT anubis_certificate_signing_keys_key_algorithm_check
    CHECK (key_algorithm IN ('ECDSA_P256', 'ML_DSA_44', 'ML_DSA_65', 'ML_DSA_87'));
