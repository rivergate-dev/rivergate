# Redis architecture

**Status:** Phase 1 runtime dependency. Current application use is limited to dependency health checks and short-lived, single-use OIDC flow state. Durable job delivery, caching, rate limiting, and coordination are not implemented.

## Current use and boundaries

- API and worker readiness check Redis availability.
- OIDC login state is stored with a short TTL, atomically consumed, and contains encrypted flow data. Redis loss invalidates in-flight sign-in flows; users can restart sign-in.
- Redis never stores root keys, KEKs, plaintext secrets, raw API tokens, or durable audit records.
- PostgreSQL remains the durable store for tenant metadata, encrypted secret versions, key metadata, identities, and audit events.

Redis is required by the current service configuration. Its current use does not include durable job delivery or Redis Streams. Project-key rotation and dynamic credential lease expiry/revocation are persisted and polled directly in PostgreSQL; the worker also runs signed audit checkpoints and health reporting. PostgreSQL is the authority for lease expiration and retry state, so Redis loss does not erase a dynamic credential lease.

## Future queue design

When a roadmap feature requires durable asynchronous work, use PostgreSQL job/outbox records as the source of truth and Redis Streams only for delivery, as described in [ADR-0004](../decisions/0004-durable-jobs-and-redis.md). The dispatcher, consumer groups, retries, leases, dead-letter state, and reconciliation are future implementation work. Secret values and raw credentials must never appear in queue payloads.

Before adding queues, define bounded payload schemas, idempotency, crash recovery, retention, Redis failure behavior, and integration tests. Redis persistence and replication are not a transaction with PostgreSQL and must not be treated as the only durable record.

## Deployment considerations

Configure authentication, TLS verification, connection and command timeouts, and resource limits for the deployment. Production Redis availability and persistence requirements must follow the feature that consumes it. A Redis outage currently makes readiness fail and prevents OIDC flow creation/consumption; it does not lose secret data or audit records. Do not claim queue recovery, job delivery, or cache invalidation until those features exist and are tested.
