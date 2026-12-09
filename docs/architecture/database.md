# Database architecture

**Status:** The current schema includes ANUBIS tenant, secret, key, policy, identity and audit data; dynamic credential metadata; HORUS CA/certificate inventory; platform recovery jobs/catalog; and the OSIRIS tenant request projection. Migrations `000010`–`000014` add rotation and Kubernetes workload identity state; `000017`–`000020` add ANUBIS KMS/provider features; `000021_horus_pki.sql` adds HORUS; `000022_osiris_recovery.sql` is the historical recovery schema, `000023_osiris_tenant_observability.sql` adds organization-scoped request measurements, and `000024_platform_recovery.sql` renames recovery records to the platform namespace. Provider-neutral cloud workload identity remains planned in ADR-0014.

## Principles

PostgreSQL is the durable source of truth. pgx is the application driver and migrations are ordered, immutable SQL files applied by a one-shot migration job. Store all secret values as authenticated ciphertext plus a wrapped per-version DEK. Never put plaintext passwords, private keys, bearer tokens, OIDC client secrets, or raw KMS credentials in application tables. Password verifiers and encrypted OIDC provider secret envelopes may be persisted. PostgreSQL metadata still reveals names, paths, access patterns and ciphertext lengths; restrict and document that exposure.

Use UUID identifiers (random UUIDv4 or UUIDv7 after compatibility review) and UTC `timestamptz`. Tenant-bearing rows include `organization_id`; use composite foreign keys to prevent accidental cross-tenant relationships. Avoid case-insensitive display names as identity. Slugs are unique within their parent and paths are normalized by the service before persistence.

## Proposed logical schema

The list separates schema already present in migrations from future design concepts. Normalize only where it supports constraints and access patterns. The current migrations do not create the future-only tables called out below.

Migration `000005_core_secrets.sql` implements the Phase 3 `projects`, `environments`, `secrets`, and `secret_versions` tables. Migration `000006_secret_access_policies.sql` enables secret-scope policy bindings and enforces organization-unique environment and secret IDs. Tenant ownership is carried through composite keys/foreign keys; the current version pointer is a deferred composite foreign key so a new secret and its first version can be committed atomically with the audit event.

Migration `000007_api_tokens.sql` implements principal-bound human personal API tokens for Phase 4. Migration `000014_kubernetes_workload_identity.sql` adds machine-kind principals, explicit Kubernetes issuer trust, exact workload identity mappings, and short-lived opaque workload token verifiers for Phase 7. The human API token and workload token records remain separate. A provider-neutral trust/mapping schema and cloud workload proofs are not implemented; design direction is in ADR-0014.

Current migrations also create audit heads/events/checkpoints, key metadata, local bootstrap and recovery state, encrypted OIDC provider configuration, project and hierarchy key-rotation jobs, encrypted dynamic PostgreSQL/Redis provider configuration, lease metadata, hashed idempotency records, and static secret rotation policies/requests. Dynamic lease rows and static rotation requests contain no password or secret value. `teams`, generalized jobs/outbox events, additional credential-provider integrations, DEK-compromise re-encryption metadata and recovery catalog metadata remain future concepts.

| Table | Important columns and invariants |
|---|---|
| `organizations` | `organization_id`, unique `slug`, `display_name`, state, timestamps |
| `identities` | exact unique `(issuer, subject)`, principal ID, `identity_type` (`human` or `machine`), mutable human display claims, active/disabled state |
| `local_credentials` | bootstrap principal, Argon2id verifier with encoded parameters, `password_change_required`, changed/disabled timestamps; never plaintext or reversible password material |
| `oidc_provider_configs` | singleton version, issuer, client ID, exact callback URL, encrypted client-secret envelope and wrapped per-config DEK; no plaintext client secret |
| `local_bootstrap_state` | bootstrap principal, OIDC-admin handoff timestamp, recovery expiry/operator label; singleton setup state |
| `local_login_limits` | hashed account/source buckets, attempt window and counter; no raw username or source address |
| `organization_memberships` | `(organization_id,principal_id)` unique, role/status, tenant and identity FKs; machine role is association-only and grants no actions |
| `system_role_bindings` | audited `system_admin` grant, first OIDC administrator explicitly handed off by the local bootstrap administrator; no secret-value permission |
| `policy_bindings` | organization/project/environment/secret scoped principal role bindings; child resources inherit parent bindings; default-deny action policy |
| `osiris_request_events` | organization-scoped component, bounded route template, status class, duration, trace ID and timestamp; 90-day retention; no request body, actor ID or resource ID |
| `auth_sessions` | SHA-256 session and CSRF verifiers, identity, expiry and revocation; no raw browser token |
| `api_tokens` | principal-bound token ID, SHA-256 verifier, name, expiry and revocation; raw bearer token is returned once and never stored |
| `workload_clusters` | explicit cluster ID, exact issuer, HTTPS JWKS URL, single expected audience, active/disabled status and configuration version |
| `workload_identity_mappings` | exact cluster, namespace, ServiceAccount name and UID mapped to one non-human principal; disablement revokes access |
| `workload_access_tokens` | opaque five-minute token ID, SHA-256 verifier, mapping/principal, expiry/revocation; raw token is returned only after durable exchange audit and never stored |
| `teams`, `team_memberships` | organization-scoped team identity and membership |
| `projects` | `id`, `organization_id`, slug, state; `UNIQUE(organization_id,id)` and scoped slug uniqueness |
| `environments` | `id`, org/project IDs, slug, policy settings; composite FK `(org,project)` |
| `secrets` | `id`, org/project/env IDs, normalized name/path, description, tags JSONB, type, expiry, current version number, deleted timestamp; unique path within env |
| `secret_versions` | `id`, org/project/env/secret IDs, monotonic logical version, created-by/time and immutable user-visible version metadata |
| `secret_version_envelopes` | immutable envelope revision ID, secret-version ID, ciphertext, nonce, algorithm, wrapped DEK, project/org/root key IDs and versions, parent-wrap metadata, crypto/AAD format versions, created-at; one active revision pointer per logical version |
| `key_records` | non-secret key metadata and wrapped child key bytes for organization KEKs/project keys: provider, parent key ID/version, scope, key ID/version, wrapped key material, lifecycle state and timestamps; never plaintext root/KEK/project key material |
| `root_key_state` | one deployment-wide active root key reference; contains no key bytes and must match the configured key provider |
| `project_key_rotation_jobs`, `key_hierarchy_rotation_jobs` | durable scope, target references, progress and audit request IDs for resumable rewrap work; no key bytes or secret values |
| `dynamic_credential_providers` | project-scoped PostgreSQL target metadata, organization-KEK reference, wrapped random config DEK, encrypted DSN, status and configuring identity; never plaintext DSN |
| `dynamic_secret_leases` | opaque lease ID, tenant/provider/principal references, state, expiry, retry/worker lease metadata and hashed issue idempotency/fingerprint; no password column or password material |
| `dynamic_credential_operations` | lease-scoped hashed idempotency key/fingerprint and renew/revoke state; no response password |
| `machine_identities` | future provider-neutral machine trust mapping: provider/account, exact subject or role, principal, status and trust version |
| `access_tokens` | future generalized workload-token verifier and mapping metadata; current Kubernetes workload token storage is in migration `000014`, separate from human personal tokens |
| `secret_rotation_policies` | tenant-scoped secret interval and next due timestamp; due requests do not contain secret material |
| `secret_rotation_requests` | due/completion/cancellation state; a normal secret update completes a pending request atomically |
| `jobs` | durable job state, kind/schema version, idempotency key, tenant/resource, non-secret payload, lease/attempt/status, redacted error code |
| `outbox_events` | job/event ID, version, destination, created/delivered time, attempts; payload non-sensitive |
| `integrations` | scoped adapter config; credential references are encrypted using the same envelope service or external secret reference |
| `audit_heads` | per-organization chain current sequence/hash with concurrency control |
| `audit_events` | immutable tenant, actor, action, resource, timestamp, outcome, source, correlation ID, chain sequence, previous/event hash, schema version; no secret values |
| `audit_checkpoints` | organization/chain ID, covered sequence range, head hash, timestamp, event/hash schema version, signature, signing key ID/version, export state; signature is independently verifiable |
| `recovery_metadata` | backup catalog, root/org/project key reference/version, verification state, restore exercise metadata; no plaintext root or child keys |
| `idempotency_records` | principal/scope/key, request fingerprint, response metadata, status and expiry; never raw secret response |

### Secret version constraints

- A secret belongs to exactly one org, project, and environment; composite FKs enforce the hierarchy.
- `UNIQUE(secret_id, version)` and monotonic version allocation under row lock/serializable update.
- Logical secret version values are immutable. Each version has one active immutable crypto envelope revision. A rollback inserts a new logical version using the selected historical plaintext after decrypt/reauthorize; it does not move the current pointer backward or mutate user-visible history.
- Ordinary parent-key rotation rewraps wrapped child-key records and envelope DEKs without changing ciphertext. A DEK/data re-encryption creates a new envelope revision with a fresh DEK; audit and retention rules determine how long the previous envelope is retained.
- Store nonce separately or in a versioned binary envelope, but define one canonical encoding and validate lengths on read. AAD is reconstructed from persisted immutable identifiers and format version.
- Current version pointer references a version of the same secret. The active envelope pointer references an envelope revision of that version. Enforce with deferred composite FKs or transaction invariants.
- Deletes are soft-delete/retention state transitions until the configured purge workflow removes ciphertext and related metadata. Key destruction can make retained ciphertext unrecoverable, so coordinate it with retention policy.

## Indexes and access patterns

For existing tables, index organization memberships by `(principal_id, organization_id, status)`; project/environment lists by `(organization_id, parent_id, slug)`; secrets by `(organization_id, environment_id, normalized_path)` and `(organization_id, environment_id, updated_at DESC, id)`; versions/envelopes by `(organization_id, secret_id, version DESC)` and `(secret_version_id, revision DESC)`; key records by `(organization_id, project_id, key_type, key_version)`; policy bindings by `(organization_id, principal_type, principal_id)`; audit by `(organization_id, created_at DESC, id)` and chain sequence; checkpoints by `(organization_id, chain_id, covered_sequence DESC)`. Add job/outbox indexes only alongside a future implementation. Use partial indexes for active jobs and non-revoked tokens where those tables exist. Avoid indexing ciphertext or high-cardinality tags unless measured.

Use cursor pagination over a stable `(created_at,id)` or `(updated_at,id)` ordering. Query plans and pool limits should be measured under realistic multi-tenant data volumes before broad indexes are added.

## Tenant isolation

Every data access carries a trusted organization context resolved from authentication and policy. DAO query methods require it and include it in SQL predicates. Parent-child joins use organization IDs, not only globally unique IDs. Composite foreign keys prevent mismatched ownership. Tenant-isolation tests exercise every read/write path including list, versions, policies, jobs and audit.

PostgreSQL Row Level Security (RLS) may be added as defense in depth using transaction-local tenant context. The application DB role must not own RLS-protected tables and must not have `BYPASSRLS`; migration role is separate. Pool connections must set and clear tenant context transaction-locally to avoid leakage. RLS is not the sole control: PostgreSQL table owners and privileged roles can bypass policies, so application authorization and explicit tenant predicates remain mandatory. See PostgreSQL's [row security documentation](https://www.postgresql.org/docs/current/ddl-rowsecurity.html).

## Transactions and locking

Use short transactions and bounded lock scopes. Secret version allocation locks only the target secret row or uses atomic increment and unique constraint retry. Policy changes and key state transitions use optimistic version columns. Per-organization audit chain append serializes on its head row. Never hold a DB transaction open while waiting on unbounded KMS/network/provider calls. Key wrapping calls happen outside transactions when safe; state transitions reserve and finalize work durably.

Migrations are forward-only in normal deploy. Use expand/contract for schema changes: add compatible schema, deploy readers/writers, backfill in resumable batches, then remove obsolete columns in a later release. For rollback, prefer application rollback while schema stays compatible; destructive migrations require backup and a documented restore path. Store migration checksum and release metadata.

## Encryption at rest and backups

Database volume encryption and encrypted backups are defense in depth, not replacements for application encryption. Backup ciphertext and wrapped DEKs with PostgreSQL; separately preserve key-provider configuration and required KEK recovery path. A backup without accessible KEKs is not a successful recovery asset. Keep backups isolated, encrypted, access-controlled, retention-bounded and restore-tested.

## Retention and partitioning

Retention is policy-driven for secret versions, audit, idempotency, sessions, and completed jobs. Purge is asynchronous, tenant-scoped, auditable and idempotent. Partition high-volume audit/events by time only after retention/query behavior is designed; PostgreSQL partitioned unique constraints require partition key consideration. Do not partition core secret metadata prematurely.
