# ADR-0006: Audit integrity, retention and availability

- **Status:** Accepted for integrity and read-availability policy; retention/export operations remain open
- **Date:** 2026-12-04
- **Decision owner:** Product owner

## Context

Audit events must be durable and tamper-evident, not ordinary logs. A hash chain stored only in PostgreSQL does not guarantee immutability: a sufficiently privileged database actor can rewrite a chain and its head. An independently verifiable checkpoint is needed to detect rewriting of already checkpointed history.

## Decision

Store append-only audit records in PostgreSQL. Canonically serialize versioned event fields and chain them with a cryptographic hash per organization. Append events in the same PostgreSQL transaction as the associated state change where possible. For a successful secret read, Rivergate may load/decrypt the value internally, but must durably commit its corresponding success event before returning any secret material to the caller. If the audit commit fails, discard the in-memory value on a best-effort basis and return an audit-unavailable error. Do not send partial or cached secret material.

Periodically sign each organization's checkpoint (chain identifier, covered sequence range, head hash, timestamp, event/hash schema version) using a signing key protected separately from data-encryption root keys. Store checkpoint metadata/signature in PostgreSQL and export signed checkpoints to an independently controlled destination. Optional external WORM storage may retain checkpoints and audit exports. Verification keys and checkpoint copies must be available outside the database being verified.

Phase 2 does not implement a bounded break-glass path. Any future exception to fail-closed reads requires a separate security design, explicit authorization, threat review and a new accepted ADR before implementation.

Runtime DB credentials may append/read audit rows but cannot update/delete them or modify chain heads except through the audited append path. Retention, export and legal-hold operations use separate privileged roles and are themselves audited. Audit payloads contain no secret values, credentials, request/response bodies, private key material or raw tokens.

## Scope and limits

Hash chaining detects changes only when compared with a trusted chain head/checkpoint. The chain alone does not prevent changes or prove immutability. A signed checkpoint stored only in the same database can be deleted; independent export is necessary to detect omission/truncation after the last externally retained checkpoint. WORM storage is optional in the product, but production deployments that require stronger evidence must configure an independent checkpoint destination and protect signing keys separately.

The Phase 2 audit migration installs mutation-rejecting triggers, but production runtime-role grants and separate migration/retention roles are not yet implemented. Local Compose uses a shared database identity and does not satisfy the production access-control decision.

## Open implementation details

- **Retention:** define default retention, customer-configurable range, export format and purge/legal-hold behavior before audit retention is implemented.
- **Throughput:** begin with a per-organization serialized chain head for simple ordered verification; benchmark and define sharding/checkpoint batching before scaling beyond the serialization point.
- **Checkpoint cadence and sink:** Phase 2 implements a configurable five-minute checkpoint interval and stores signed checkpoints in PostgreSQL. External export and WORM adapters remain follow-up work; production must configure an independently controlled destination before treating checkpoints as externally anchored.

## Consequences

Signed checkpoints require a separate key lifecycle, access policy and recovery procedure. Export failures must be visible and alertable; the maximum uncheckpointed window must be explicit. Fail-closed read behavior can reduce availability during audit outages; this is the accepted security policy. Optional WORM support must not be represented as enabled unless configured and verified.
