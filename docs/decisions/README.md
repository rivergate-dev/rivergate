# Architecture decision register

These records track Phase 0 decisions and remaining design details. The product owner supplied the key custody, key isolation and audit integrity decisions on 2026-12-04; those ADRs are marked accepted. **Proposed** choices remain recommendations and **Open** details must be resolved before their dependent implementation milestone.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | modular monolith with separate API and worker processes | Proposed |
| [0002](0002-envelope-encryption.md) | per-version AES-256-GCM envelope encryption and immutable versions | Accepted for format/hierarchy; implementation review before production |
| [0003](0003-key-custody-and-bootstrap.md) | local root-key custody initially; external KMS/HSM adapter architecture | Accepted |
| [0004](0004-durable-jobs-and-redis.md) | PostgreSQL outbox/job state with Redis Streams delivery | Proposed |
| [0005](0005-tenant-isolation.md) | organization KEK, project key, per-version DEK; tenant-scoped SQL | Accepted |
| [0006](0006-audit-integrity.md) | append-only PostgreSQL audit, hash chain, separate signing keys, signed checkpoints, fail-closed reads | Accepted; retention and export operations remain open |
| [0007](0007-operator-identity.md) | short-lived Kubernetes workload identity and explicit Secret sync | Proposed; API trust contract approval before implementation |
| [0008](0008-human-authentication.md) | one-time local bootstrap admin and OIDC human sign-in | Accepted for Phase 2; machine identities deferred |
| [0009](0009-personal-api-tokens.md) | principal-bound personal API tokens for CLI and SDK | Accepted for Phase 4; independent machine identities/scopes deferred |

Remaining open items are intentionally listed in their ADRs and do not authorize insecure defaults. The revised bootstrap, backup, recovery, compromise and rotation procedures were reviewed before Phase 1 began. Phases 1–3 implementation and developer-reported verification are complete. Phase 4 adds the public OpenAPI contract, personal API token lifecycle, Go SDK and Go CLI; its manual verification remains pending. Independent security review and a disposable OIDC/bootstrap operational smoke exercise remain broader rollout gates. Production export/WORM sink, rotation workers and external KMS/HSM adapters remain future work.
