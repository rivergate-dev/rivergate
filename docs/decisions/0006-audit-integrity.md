# ADR-0006: Audit integrity, retention and availability

- **Status:** Approval required
- **Date:** 2026-12-04

## Context

Audit events must be durable and tamper-evident, not ordinary logs. Secret retrieval needs an event before plaintext disclosure. A database administrator may be able to alter rows, and any hash chain stored only in that same database can be recomputed by a sufficiently privileged attacker.

## Proposed direction

Append events transactionally with state changes. For sensitive reads, persist the event before returning the value; fail closed if that persistence is unavailable. Store immutable event fields, per-chain sequence, previous hash and event hash. Add signed/checkpointed chain heads exported to a separately controlled destination or customer-controlled archive to make privileged DB rewriting detectable. Keep audit payloads free of secret values and tokens. Runtime DB role can insert/read but not update/delete audit rows; retention/export role is separate and audited.

## Approval required

1. **Availability:** confirm fail-closed secret retrieval when durable audit write fails. Recommendation: yes.
2. **Integrity:** select hash-chain only, or hash-chain plus signed external checkpoints. Recommendation: checkpoints for tamper evidence against DB admins.
3. **Retention:** define default retention, customer-configurable range, export format and purge/legal-hold behavior. This may be jurisdiction/customer dependent and is not assumed here.
4. **Throughput:** select per-organization serialized chain, sharded chain heads, or append batches. Start with per-organization chain unless measured load requires sharding; preserving a total organization ordering creates a serialization point.

## Consequences

Tamper evidence requires key custody and off-database checkpoint durability; it is not achieved by a hash column alone. Fail-closed semantics can reduce availability during audit storage incidents. Retention policy affects partitioning and compliance claims.
