# Database architecture

**Status:** Phase 0 proposal.

## Principles

PostgreSQL is the durable source of truth. pgx is the application driver and migrations are ordered, immutable SQL files applied by a one-shot migration job. Store all secret values as authenticated ciphertext plus a wrapped per-version DEK. Never put plaintext values, private keys, password fields, bearer tokens, or raw KMS credentials in application tables. PostgreSQL metadata still reveals names, paths, access patterns and ciphertext lengths; restrict and document that exposure.

Use UUID identifiers (random UUIDv4 or UUIDv7 after compatibility review) and UTC `timestamptz`. Tenant-bearing rows include `organization_id`; use composite foreign keys to prevent accidental cross-tenant relationships. Avoid case-insensitive display names as identity. Slugs are unique within their parent and paths are normalized by the service before persistence.

## Proposed logical schema

The list is conceptual; normalize only where it supports constraints and access patterns.

| Table | Important columns and invariants |
|---|---|
| `organizations` | `id`, unique `slug`, `display_name`, state, timestamps |
| `users` | `id`, normalized unique login/issuer-subject identity metadata, state; no plaintext passwords if OIDC-only initial launch |
| `organization_memberships` | `(organization_id,user_id)` unique, role/status, composite tenant FK |
| `teams`, `team_memberships` | organization-scoped team identity and membership |
| `projects` | `id`, `organization_id`, slug, state; `UNIQUE(organization_id,id)` and scoped slug uniqueness |
| `environments` | `id`, org/project IDs, slug, policy settings; composite FK `(org,project)` |
| `secrets` | `id`, org/project/env IDs, normalized name/path, description, tags JSONB, type, expiry, current version number, deleted timestamp; unique path within env |
| `secret_versions` | `id`, org/project/env/secret IDs, monotonic version, ciphertext, nonce, algorithm, wrapped DEK, KEK/provider key ref and version, format version, AAD format version, created-by, created-at; immutable after insert |
| `key_records` | non-secret key metadata: provider, external key reference, scope, lifecycle state, key version, timestamps; no plaintext key material |
| `policy_bindings` | org, scope type/id, principal type/id, role/policy id, conditions version; indexed by tenant and principal |
| `machine_identities` | org/scope, name, issuer/audience/config, status, expiry policy |
| `access_tokens` | identity, token hash/verifier, scope, created/expiry/revocation metadata; never raw token |
| `sessions` | opaque session verifier/hash, principal, expiry/revocation metadata and limited auth context |
| `rotation_policies` | org/project/secret scope, provider type, encrypted provider config reference, schedule, retry/policy version |
| `jobs` | durable job state, kind/schema version, idempotency key, tenant/resource, non-secret payload, lease/attempt/status, redacted error code |
| `outbox_events` | job/event ID, version, destination, created/delivered time, attempts; payload non-sensitive |
| `dynamic_secret_leases` | provider reference, principal, resource, expiry/renew/revoke state; do not store returned credential plaintext |
| `integrations` | scoped adapter config; credential references are encrypted using the same envelope service or external secret reference |
| `audit_heads` | per-chain current sequence/hash with concurrency control |
| `audit_events` | immutable tenant, actor, action, resource, timestamp, outcome, source, correlation ID, previous/event hash, schema version; no secret values |
| `recovery_metadata` | backup catalog, key reference/version, verification state, restore exercise metadata; no root key |
| `idempotency_records` | principal/scope/key, request fingerprint, response metadata, status and expiry; never raw secret response |

### Secret version constraints

- A secret belongs to exactly one org, project, and environment; composite FKs enforce the hierarchy.
- `UNIQUE(secret_id, version)` and monotonic version allocation under row lock/serializable update.
- Secret version ciphertext, nonce, wrapped DEK, crypto identifiers and actor/time are immutable. A rollback inserts a new version using the selected historical plaintext after decrypt/reauthorize; it does not move the current pointer backward or mutate history.
- Store nonce separately or in a versioned binary envelope, but define one canonical encoding and validate lengths on read. AAD is reconstructed from persisted immutable identifiers and format version.
- Current version pointer references a version of the same secret. Enforce with a deferred composite FK or transaction invariant.
- Deletes are soft-delete/retention state transitions until the configured purge workflow removes ciphertext and related metadata. Key destruction can make retained ciphertext unrecoverable, so coordinate it with retention policy.

## Indexes and access patterns

Index organization memberships by `(user_id, organization_id, status)`; project/environment lists by `(organization_id, parent_id, slug)`; secrets by `(organization_id, environment_id, normalized_path)` and `(organization_id, environment_id, updated_at DESC, id)`; versions by `(organization_id, secret_id, version DESC)`; policy bindings by `(organization_id, principal_type, principal_id)`; jobs by `(state, available_at)` and `(lease_expires_at)`; outbox by `(delivered_at, created_at)`; audit by `(organization_id, created_at DESC, id)` and chain sequence. Use partial indexes for active jobs and non-revoked tokens. Avoid indexing ciphertext or high-cardinality tags unless measured.

Use cursor pagination over a stable `(created_at,id)` or `(updated_at,id)` ordering. Query plans and pool limits should be measured under realistic multi-tenant data volumes before broad indexes are added.

## Tenant isolation

Every data access carries a trusted organization context resolved from authentication and policy. DAO query methods require it and include it in SQL predicates. Parent-child joins use organization IDs, not only globally unique IDs. Composite foreign keys prevent mismatched ownership. Tenant-isolation tests exercise every read/write path including list, versions, policies, jobs and audit.

PostgreSQL Row Level Security (RLS) may be added as defense in depth using transaction-local tenant context. The application DB role must not own RLS-protected tables and must not have `BYPASSRLS`; migration role is separate. Pool connections must set and clear tenant context transaction-locally to avoid leakage. RLS is not the sole control: PostgreSQL table owners and privileged roles can bypass policies, so application authorization and explicit tenant predicates remain mandatory. See PostgreSQL's [row security documentation](https://www.postgresql.org/docs/current/ddl-rowsecurity.html).

## Transactions and locking

Use short transactions and bounded lock scopes. Secret version allocation locks only the target secret row or uses atomic increment and unique constraint retry. Policy changes and key state transitions use optimistic version columns. Audit chain append serializes on the appropriate head row; chain granularity and write throughput require explicit decision. Never hold a DB transaction open while waiting on unbounded KMS/network/provider calls.

Migrations are forward-only in normal deploy. Use expand/contract for schema changes: add compatible schema, deploy readers/writers, backfill in resumable batches, then remove obsolete columns in a later release. For rollback, prefer application rollback while schema stays compatible; destructive migrations require backup and a documented restore path. Store migration checksum and release metadata.

## Encryption at rest and backups

Database volume encryption and encrypted backups are defense in depth, not replacements for application encryption. Backup ciphertext and wrapped DEKs with PostgreSQL; separately preserve key-provider configuration and required KEK recovery path. A backup without accessible KEKs is not a successful recovery asset. Keep backups isolated, encrypted, access-controlled, retention-bounded and restore-tested.

## Retention and partitioning

Retention is policy-driven for secret versions, audit, idempotency, sessions, and completed jobs. Purge is asynchronous, tenant-scoped, auditable and idempotent. Partition high-volume audit/events by time only after retention/query behavior is designed; PostgreSQL partitioned unique constraints require partition key consideration. Do not partition core secret metadata prematurely.
