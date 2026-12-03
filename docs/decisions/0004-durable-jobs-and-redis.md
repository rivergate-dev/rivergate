# ADR-0004: Durable jobs in PostgreSQL, Redis Streams for delivery

- **Status:** Proposed
- **Date:** 2026-12-04

## Context

Secret/key rotation and dynamic credential work must survive worker restarts, support retries, and avoid duplicate external side effects. Redis is required but Redis Pub/Sub is not durable.

## Decision

Write jobs and outbox events transactionally in PostgreSQL. Dispatch opaque job IDs through Redis Streams consumer groups. Keep job state, attempts, leases, deadlines and dead-letter status in PostgreSQL; consumers are at-least-once and idempotent. Reconcile from PostgreSQL after Redis loss. Stream messages contain no secret values or raw credentials.

## Consequences

Adds outbox/dispatcher/reconciliation logic and PostgreSQL write load, but allows queue rebuild and avoids treating Redis persistence/failover as the sole durable guarantee. External side effects require provider idempotency or recovery logic. Redis durability and HA still need production qualification.
