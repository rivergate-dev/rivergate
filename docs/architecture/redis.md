# Redis architecture

**Status:** Phase 0 proposal.

## Role and durability boundary

Redis is a required operational dependency, but PostgreSQL remains the source of truth for secrets, job intent/state, identities, policies, and audit records. Redis Pub/Sub is not used for work that must survive disconnection. Redis Streams with consumer groups provide delivery/acknowledgement mechanics; PostgreSQL outbox and job rows provide recovery if a stream entry is lost. Redis can be rebuilt without losing secret data or durable workflow intent.

Redis Streams provide pending-entry recovery and at-least-once processing, but persistence/replication behavior depends on Redis configuration and may still lose recent writes on failover. Configure and test AOF/fsync, HA, authentication, ACLs and TLS according to the deployment's job-delay objectives; do not treat Redis replication as a transaction with PostgreSQL. See [Redis Streams persistence and safety](https://redis.io/docs/latest/develop/data-types/stream/).

## Use cases

- `jobs:{queue}` Streams: opaque job identifiers and schema version only. Consumer groups distribute jobs to worker replicas. Consumers acknowledge only after durable state update. Pending entries are reclaimed after a conservative processing timeout.
- `cache:{domain}:{version}:{key}`: non-authoritative, tenant-scoped cache entries with explicit TTL and invalidation. Do not cache secret plaintext or authorization decisions beyond a short, policy-version-bound window.
- `ratelimit:{principal}:{bucket}`: bounded counters with expiry. Key contents must avoid leaking raw tokens; use stable hashes of principals.
- `coord:{resource}`: short-lived leases/locks only when PostgreSQL state transition alone is insufficient. Locks are advisory; correctness comes from DB compare-and-swap/idempotency, and lock ownership uses unique tokens with bounded TTL.
- `auth:oidc:{nonce}`: short-lived, one-time auth flow state. Any value that would enable session/token replay is encrypted or represented only by an opaque verifier. Use strict TTL and single-use consume semantics.
- `session:{opaque-id}`: optional cache of minimal session state, encrypted if it includes sensitive claims, bounded TTL, revocation check/version. PostgreSQL session record remains authoritative if persistent sign-out/revocation semantics require it.

Redis never stores root keys, KEKs, plaintext secrets, dynamic credential values, raw API tokens, or the only copy of pending/active durable jobs.

## Queue protocol

1. A domain transaction writes `jobs` and `outbox_events` together.
2. Dispatcher reads undelivered rows using `FOR UPDATE SKIP LOCKED`, publishes `{job_id, schema_version}` to the stream, and marks delivery. If a crash occurs after publish but before mark, duplicate delivery is allowed.
3. Worker reads with `XREADGROUP`, reloads the job from PostgreSQL, validates state/schema, claims a time-bounded lease, and performs one idempotent step.
4. On success, it commits terminal/progress state in PostgreSQL, then `XACK`s. On retryable failure, persist `available_at`, attempt count and safe error code; ack the old stream entry and let the dispatcher publish again at due time. On permanent/exhausted failure, persist dead-letter status and emit a sanitized event; the stream itself is not the dead-letter source of truth.
5. A periodic reconciler republishes due pending jobs with no active delivery marker. It can scan bounded indexed batches and is safe to repeat.

Job attempts are at-least-once, not exactly-once. External credential changes need provider idempotency or read-after-write reconciliation. Redis stream retention must not delete unacknowledged references; use consumer-aware trimming available in the deployed Redis version or conservative bounded cleanup after checking group state. Verify exact command support during deployment qualification.

## Names, values and TTLs

Use a configured deployment prefix and schema version, e.g. `rg:{env}:jobs:rotation:v1`. Avoid tenant names, secret paths, or plaintext identifiers in key names. Every ephemeral key has a code-reviewed TTL or a documented durable lifecycle. Encode values with a versioned bounded format (JSON/MessagePack only if size and parser limits are enforced); never serialize arbitrary Go objects. Stream fields are allowlisted and payload size capped.

No Redis key should contain a secret value, credential, private key, or root key. If authentication state needs sensitive material, store only a random reference to encrypted durable state or use authenticated encryption with a key outside Redis and a short TTL.

## Configuration and operations

Configure connection URL/host, TLS verification, ACL username/password or workload auth, database number/prefix, pool/timeout limits, command timeout, cluster/sentinel mode and health thresholds independently from PostgreSQL. Production chart values must support external Redis. Bundled Redis is a convenience profile with persistence and security settings documented; it is not silently enabled in HA production profiles.

Monitor availability, latency, memory, eviction count, stream length, pending-entry age/count, consumer lag, reconnects, AOF status, replication health and queue retry/dead-letter rate. Do not expose stream contents in dashboards. A Redis outage makes readiness false for operations that require queue/auth state, while read-only PostgreSQL-backed operations may remain available only if explicitly safe. Document which APIs are shed during outage.
