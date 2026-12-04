# ADR-0005: Tenant isolation and key scope

- **Status:** Accepted
- **Date:** 2026-12-04
- **Decision owner:** Product owner

## Context

Every request must enforce organization boundaries in application policy and data queries. Cryptographic scope determines blast radius, KMS cost and recovery complexity.

## Decision

Use organization-level KEKs, project-level encryption keys, and a unique DEK for each secret version. The hierarchy is:

```text
Root key / provider KEK
  └── organization KEK
       └── project encryption key
            └── per-secret-version DEK
                 └── AES-256-GCM ciphertext
```

The local provider wraps organization KEKs with a versioned root key, organization KEKs wrap project keys, and project keys wrap version DEKs. External KMS/HSM providers may implement these wrapping steps with provider-managed keys, provided the adapter preserves scope, key-version metadata and recovery semantics without exporting non-exportable keys. The hierarchy is designed for independent rotation and recovery at organization, project and root scope; the current implementation limits these capabilities as described below. A DEK is never shared between logical secret versions; cryptographic re-encryption of a version uses a fresh DEK and records a new immutable envelope revision.

Use organization ownership on every tenant row, composite foreign keys, explicit organization-scoped SQL predicates, and backend authorization in every use case. Suspended organizations, memberships, and identities fail authorization closed. RLS may be added as defense in depth with a non-owner runtime role; it is not the only isolation control. AAD binds each encrypted envelope to organization, project, environment, secret, secret version and envelope format/revision.

Key rotation and recovery must be independently tracked at organization and project scope. Phase 6 implements project-key activation and durable DEK rewrap jobs, organization KEK rotation, and operator-initiated root-key rewrap. The developer reported automated checks passing on 2026-12-04; disposable rotation/recovery exercises and key retirement remain open. DEK-compromise re-encryption is not implemented. Do not treat key metadata alone as rotation; exercise the batch jobs and restore procedures before relying on them operationally. See [ADR-0010](0010-project-key-rotation-jobs.md) and [ADR-0012](0012-hierarchical-key-rotation.md).

## Consequences

The hierarchy has more metadata and rotation work than a single global key, but limits routine key administration and compromise scope to an organization or project. Provider adapters must support the required hierarchy or map logical levels safely. Changing scope after data exists requires rewrap and verified recovery. RLS remains an implementation choice, but tenant-scoped application queries and relational constraints are required. Until rotation and recovery workflows are implemented and reviewed, production use requires an exercised operator recovery plan and must not assume that key version metadata alone provides rotation.
