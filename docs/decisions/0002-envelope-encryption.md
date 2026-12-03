# ADR-0002: Per-version envelope encryption

- **Status:** Accepted for initial format/hierarchy; independent implementation review required before production secret use
- **Date:** 2026-12-04

## Context

Secret values must be confidential from PostgreSQL, Redis, backups, and telemetry. Historical versions must remain decryptable through ordinary rotation.

## Decision

Encrypt each logical secret version with a fresh random 256-bit DEK using AES-256-GCM. The key hierarchy is root key → organization KEK → project encryption key → per-version DEK. Root key material is outside PostgreSQL and Redis; wrapped organization/project keys, wrapped DEKs and metadata may be stored in PostgreSQL. Bind each ciphertext to tenant/project/environment/secret/version/envelope format using versioned canonical AAD. Persist encrypted values and wrapped key metadata only. Rotate parent keys by rewrapping child keys; use a fresh DEK and immutable envelope revision for data-format or compromise-driven re-encryption. Use established Go crypto APIs, never custom primitives.

## Consequences

Provider access is needed for every decrypt; provider outages affect secret reads. Key retention and recovery become part of data durability. Per-version DEKs simplify nonce safety and isolate data keys but add wrapping calls/metadata. Key custody and the organization/project boundary are accepted in ADR-0003 and ADR-0005. This ADR does not approve a claim of FIPS/PQC status; implementation still requires independent cryptographic review.
