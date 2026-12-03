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

Remaining open items are intentionally listed in their ADRs and do not authorize insecure defaults. The revised bootstrap, backup, recovery, compromise and rotation procedures were reviewed before Phase 1 began. Phase 1 is complete; the developer reported passing PostgreSQL/Redis integration tests and healthy Compose services. Before Phase 2 audit implementation, settle secret-read behavior during audit outages; define audit retention, checkpoint cadence and external sink configuration before those features ship.
