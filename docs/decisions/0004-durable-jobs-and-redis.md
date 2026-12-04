# ADR-0004: Durable jobs in PostgreSQL, Redis Streams for delivery

- **Status:** Proposed
- **Date:** 2026-12-04

## Context

Secret/key rotation and dynamic credential work must survive worker restarts, support retries, and avoid duplicate external side effects. Redis is required but Redis Pub/Sub is not durable.

## Decision

Write jobs and outbox events transactionally in PostgreSQL. Dispatch opaque job IDs through Redis Streams consumer groups. Keep job state, attempts, leases, deadlines and dead-letter status in PostgreSQL; consumers are at-least-once and idempotent. Reconcile from PostgreSQL after Redis loss. Stream messages contain no secret values or raw credentials.

## Consequences

Adds outbox/dispatcher/reconciliation logic and PostgreSQL write load, but allows queue rebuild and avoids treating Redis persistence/failover as the sole durable guarantee. External side effects require provider idempotency or recovery logic. Redis durability and HA still need production qualification.

The first Phase 6 project-key rotation is database-bound and uses a PostgreSQL job row, row locks, a durable cursor, and transactionally committed progress/audit events. It does not publish work to Redis because there is no external side effect to deliver. This is a narrow implementation of durable job state, not acceptance of the general Redis Streams outbox design above.

The PostgreSQL dynamic credential lease worker also polls authoritative PostgreSQL state directly for expiry/revocation and retry. It does not use Redis Streams. Its provider side effect is idempotent by generated lease role name, and each finalized state transition commits with its audit event. General outbox delivery remains unimplemented.
