# ADR-0002: Per-version envelope encryption

- **Status:** Proposed; cryptographic review required
- **Date:** 2026-12-04

## Context

Secret values must be confidential from PostgreSQL, Redis, backups, and telemetry. Historical versions must remain decryptable through ordinary rotation.

## Decision

Encrypt each immutable secret version with a fresh random 256-bit DEK using AES-256-GCM. Wrap the DEK with a project-scoped KEK through a provider interface. Bind ciphertext to tenant/project/environment/secret/version/format using versioned canonical AAD. Persist ciphertext and wrapped key metadata only. Rotate KEKs by rewrapping DEKs; use fresh DEKs and re-encryption for data-format or compromise-driven migration. Use established Go crypto APIs, never custom primitives.

## Consequences

Provider access is needed for every decrypt; provider outages affect secret reads. Key retention and recovery become part of data durability. Per-version DEKs simplify nonce safety and isolate data keys but add wrapping calls/metadata. This ADR does not choose the local key bootstrap method or approve a claim of FIPS/PQC status.
