# Audit engine architecture

**Status:** The audit foundation is implemented and developer-verified. Phase 2 authentication/key-management and Phase 3 core secrets management add audited login/session/bootstrap, key metadata, secret and policy mutations, and fail-closed value reads. The developer reported passing Phase 3 tests, lint, build and Compose checks. API token issuance/revocation and the newly implemented bounded recovery activation/use/deactivation are transactionally audited; the revised authentication flow has not yet been manually exercised. Independent security review and external checkpoint export remain outstanding. No secret-read audit bypass is implemented or approved.

## Durability and fail-closed secret reads

PostgreSQL is the durable audit store. A successful read must not return secret bytes until the matching success event is committed in PostgreSQL. The authorized secret use case may fetch/decrypt the value into process memory, then call the audit read gate. The gate appends and commits the event before releasing the byte slice. If append/commit fails, it clears the in-memory byte slice on a best-effort basis and returns an audit-unavailable error; handlers must not write the value, cache it, or retry without re-authorizing. Go memory zeroization is best effort only.

Authorization denials and failed retrievals are separate events with safe outcome codes and no value material. The event contains actor, tenant, stable resource ID, action, timestamp, outcome, request/correlation ID and bounded source metadata. It must not contain values, credential fragments, request/response bodies, private keys or access tokens.

Phase 2 has no degraded mode, bypass flag, environment override, administrator exception or automatic queue-and-return behavior for secret reads when audit persistence fails. Any future exception to this audit requirement requires a separate threat model, explicit authorization scope, durable gap records, bounded operation and duration, alerts, recovery/reconciliation policy, and a new accepted ADR.

## PostgreSQL append and hash chain

Each organization has one ordered chain. The append transaction creates/locks its `audit_heads` row, assigns the next sequence, hashes the canonical event plus previous hash, inserts the immutable event, updates the head and commits. All of these operations are one transaction. A failed event insert or head update rolls back the entire append. The writer returns success only after `COMMIT` succeeds.

Canonical encoding is versioned and independent of JSONB serialization. It includes the event schema version, event ID, organization ID, sequence, UTC event time, actor type/ID, action, resource type/ID, outcome, request ID and allowlisted source fields. Each string is length-prefixed; timestamps and integers use fixed-width network byte order. The event hash is `SHA-256(previous_hash || canonical_event)`. The genesis previous hash is 32 zero bytes. Event rows are guarded by mutation-rejecting triggers; production role grants remain deployment work. A privileged database owner can still alter the database; hash chaining alone is not immutability.

`PostgresStore.VerifyOrganization` checks contiguous sequence numbers, previous-hash links, canonical event fields, event hashes, and the stored chain head in one repeatable-read snapshot. Checkpoint signatures can be independently checked with the signer public key and key ID. External checkpoint copies are still required to detect privileged rewriting or deletion of database history.

## Signed checkpoints

At a configurable five-minute interval, the checkpoint process reads each organization chain head and signs a canonical checkpoint containing format version, organization ID, covered sequence, head hash, creation time, hash algorithm and signer key ID. Phase 2 uses a distinct Ed25519 signing key loaded from a protected key file; this key is not derived from or shared with data-encryption keys. Checkpoint rows and signatures are synchronously committed to PostgreSQL. The current slice does not export checkpoints externally. Public verification keys and signed checkpoint copies must be retained independently to detect rewriting/truncation of already anchored history; WORM protection is not provided by PostgreSQL alone.

The signing key file is generated only by an explicit command, is excluded from PostgreSQL/Redis and the application image, and is mounted only to the checkpoint worker. Production permissions must restrict it to the worker identity. Signer rotation retains old public keys for verification and records signer key IDs on each checkpoint.

## Schema and access boundary

- `audit_heads`: one row per organization with current sequence/hash plus a checkpoint watermark; append updates chain position, and checkpoint transactions update the watermark.
- `audit_events`: append-only event data, sequence, previous hash and event hash; no update/delete path.
- `audit_checkpoints`: immutable signed chain-head checkpoints with key ID/version and format metadata.
- A future export-delivery table/adapter may track external checkpoint delivery; it is not part of this slice.

The migration installs mutation-rejecting triggers on event and checkpoint rows. This is a guard against routine mistakes, not a boundary against the table owner or a superuser. Role-specific runtime grants and separate production migration/owner credentials remain deployment work; local Compose currently uses one database identity and does not demonstrate production privilege separation.

## Operations and limits

An audit database outage makes authorized secret reads unavailable. Appends set `synchronous_commit=on` and fail closed if PostgreSQL reports `fsync=off`; production failover durability still depends on the deployment's replication policy. Alert on append failures, checkpoint worker health, oldest uncheckpointed chain head, and future export backlog. Do not report zero audit errors when instrumentation cannot determine the state. External export, retention, purge/legal-hold, production DB role separation, and a WORM-specific adapter are not implemented in this milestone. Phase 3 value endpoints use the read gate. Authentication success, logout, bootstrap and recovery events, tenant creation/membership changes, key creation, scoped policy changes, project/environment lifecycle, and secret writes append audit events in the same PostgreSQL transaction as their state changes. Recovery alert delivery is not implemented.
