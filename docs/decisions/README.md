# Architecture decision register

These records track Phase 0 decisions and remaining design details. The product owner supplied the key custody, key isolation and audit integrity decisions on 2026-12-04; those ADRs are marked accepted. **Proposed** choices remain recommendations and **Open** details must be resolved before their dependent implementation milestone.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | modular monolith with separate API and worker processes | Proposed |
| [0002](0002-envelope-encryption.md) | per-version AES-256-GCM envelope encryption and immutable versions | Proposed; cryptographic review required |
| [0003](0003-key-custody-and-bootstrap.md) | local root-key custody initially; external KMS/HSM adapter architecture | Accepted |
| [0004](0004-durable-jobs-and-redis.md) | PostgreSQL outbox/job state with Redis Streams delivery | Proposed |
| [0005](0005-tenant-isolation.md) | organization KEK, project key, per-version DEK; tenant-scoped SQL | Accepted |
| [0006](0006-audit-integrity.md) | append-only PostgreSQL audit, hash chain, separate signing keys and signed checkpoints | Accepted for integrity architecture; availability/retention details open |
| [0007](0007-operator-identity.md) | short-lived Kubernetes workload identity and explicit Secret sync | Proposed; API trust contract approval before implementation |

Remaining open items are intentionally listed in their ADRs and do not authorize insecure defaults. The revised bootstrap, backup, recovery, compromise and rotation procedures have had an internal consistency review. Phase 1 has not started and remains paused for product-owner review of the revised security architecture. Phase 2 must settle the read behavior during audit outages; audit retention, checkpoint cadence and external sink configuration must be settled before those features ship.
