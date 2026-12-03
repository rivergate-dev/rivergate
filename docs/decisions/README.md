# Architecture decision register

These records are Phase 0 proposals. **Proposed** choices are the recommended design for review, not silently approved implementation decisions. Items labeled **Approval required** are security-, data-, or deployment-significant and must be resolved before the affected milestone begins.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | modular monolith with separate API and worker processes | Proposed |
| [0002](0002-envelope-encryption.md) | per-version AES-256-GCM envelope encryption and immutable versions | Proposed; cryptographic review required |
| [0003](0003-key-custody-and-bootstrap.md) | software-key bootstrap and allowed production provider modes | **Approval required** |
| [0004](0004-durable-jobs-and-redis.md) | PostgreSQL outbox/job state with Redis Streams delivery | Proposed |
| [0005](0005-tenant-isolation.md) | application authorization and tenant-scoped SQL; optional RLS defense | **Approval required** on key isolation boundary |
| [0006](0006-audit-integrity.md) | tamper-evident audit chain, retention and fail-closed read policy | **Approval required** |
| [0007](0007-operator-identity.md) | short-lived Kubernetes workload identity and explicit Secret sync | Proposed; API trust contract approval before implementation |

Approval should identify the accepted option and any constraints. If the product owner wants an alternative, update the ADR before implementation and update dependent docs.
