-- Retire the OIDC-claimed one-time token flow. The legacy row contains only a
-- verifier and consumption metadata; it cannot be reused by local bootstrap.
DROP TABLE IF EXISTS bootstrap_credentials;
