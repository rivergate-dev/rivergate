# Rivergate architecture overview

**Status:** Phases 1–3 implementation and developer-reported verification are complete. Phase 4 API, SDK and CLI implementation is underway; manual verification remains pending. Independent security review and OIDC/bootstrap operational smoke remain gates before broader rollout.

## Product shape

Rivergate starts as a modular Go monolith with two runnable roles: a stateless HTTP API and a background worker. Both use the same internal domain packages and PostgreSQL schema. The dashboard is a separate React/TypeScript application that uses only the public versioned API. The Kubernetes Operator, CLI, and Go SDK are independent clients of that API; none reads the application database directly.

PostgreSQL is the durable source of truth. It stores tenant and identity metadata, encrypted secret versions, wrapped data keys, job state/outbox records, and audit events. Redis is an operational dependency for cache, rate limits, short-lived coordination, and delivery of queued work. Loss of Redis may delay jobs but must not lose the durable job intent or secret data. Key-encryption keys are held by a configured key provider, never in PostgreSQL or Redis.

```mermaid
flowchart LR
  UI[React dashboard] -->|HTTPS /api/v1| API[Go API]
  CLI[CLI / Go SDK] -->|HTTPS /api/v1| API
  OP[Kubernetes Operator] -->|HTTPS /api/v1| API
  API --> AUTH[Identity and policy]
  API --> SEC[Secrets and versioning]
  SEC --> CRYPTO[Crypto and key provider]
  API --> PG[(PostgreSQL)]
  API --> REDIS[(Redis)]
  API --> OUTBOX[Transactional outbox]
  OUTBOX --> STREAM[Redis Streams]
  STREAM --> WORKER[Go worker]
  WORKER --> PG
  WORKER --> CRYPTO
  API --> AUDIT[Audit writer]
  WORKER --> AUDIT
  API --> OTEL[OTel pipeline]
  WORKER --> OTEL
  CRYPTO --> KMS[External KMS / HSM / local provider]
```

The KMS/HSM provider may be remote and is a separate trust boundary. The initial Rivergate-managed local provider uses an explicitly provisioned root-key file outside PostgreSQL, Redis and the process image. Root key material is never persisted in either database. The hierarchy and approved local custody model are documented in [ADR-0003](../decisions/0003-key-custody-and-bootstrap.md), [ADR-0005](../decisions/0005-tenant-isolation.md), and [key lifecycle procedures](key-lifecycle.md).

## Component boundaries

| Component | Owns | Must not own |
|---|---|---|
| `identity` | human OIDC, one-time bootstrap, sessions, principal-bound API tokens, memberships and identity storage | secret decryption; independent machine identities are deferred |
| `authorization` | policy evaluation and resource/action decisions | UI-only enforcement |
| `organization`, `projects`, `environments` | tenant hierarchy and lifecycle | cryptographic implementation |
| `secrets`, `versioning` | secret metadata, immutable versions, retrieval and rollback orchestration | root key material |
| `crypto` | AEAD, envelope format, AAD encoding, crypto metadata validation | HTTP, SQL or tenant policy |
| `keymanagement` | key-provider interface, key lifecycle, rewrap workflows | secret API transport |
| `rotation`, `dynamicsecrets` | durable workflows and provider contracts | static secret persistence as plaintext |
| `delivery`, `integrations` | supported API/client contracts and external adapters | direct database access from clients |
| `audit` | durable security events and integrity proofs | operational logs as audit source |
| `observability` | metrics, traces, health and operational views | secret values or audit replacement |
| `recovery` | backup/restore orchestration metadata and runbooks | sole copy of encryption keys |
| `platform` | config, PostgreSQL/Redis clients, HTTP middleware, telemetry setup | domain policy decisions |

Domain packages depend on interfaces, not concrete adapters. `crypto` remains independent of `secrets`, SQL, and HTTP. Composition happens in `cmd/server` and `cmd/worker`. Keep shared packages internal initially; extract only after a real deployment boundary is justified.

## Main request and data flows

### Secret write

1. Authenticate the caller and resolve organization, project, environment, and action.
2. Authorize on the backend; validate path and payload size/type.
3. Resolve the organization KEK and project encryption key, allocate the next version, create a fresh random 256-bit DEK, encrypt the value with AES-256-GCM and canonical AAD, wrap the DEK through the project key, persist ciphertext and wrapped key metadata, advance the secret's current-version pointer, and append the audit event.
4. Commit. Return metadata and version identifier only. Never echo secret contents in response, logs, error text, events, or telemetry.

### Secret read

1. Authenticate and authorize against the exact resource and requested version.
2. Durably record the successful retrieval audit event before returning any plaintext. ADR-0006 requires fail-closed disclosure if that event cannot be committed; Phase 2 has no break-glass behavior.
3. Fetch only the authorized encrypted version, unwrap its DEK via the key provider, verify AAD and GCM tag, and return the value over TLS with `Cache-Control: no-store`.
4. Scrub transient byte buffers where practical; Go does not guarantee reliable zeroization of all copies. Bound response sizes and avoid shared caches.

### Background workflow

1. API transaction writes domain state plus an outbox entry in PostgreSQL.
2. Dispatcher publishes an opaque job ID to a Redis Stream and marks the outbox entry delivered. A crash at either boundary can cause duplicate publication, so consumers must be idempotent.
3. Worker claims work, reloads authoritative job data from PostgreSQL, uses lease/attempt state and idempotency key, records progress/results in PostgreSQL, and acknowledges the stream entry only after durable completion or durable retry/dead-letter transition.
4. Redis loss is recovered by replaying undelivered/expired outbox entries. Job payloads contain identifiers and bounded non-sensitive parameters, never secret values or raw credentials.

## Trust boundaries and data classes

1. **Untrusted clients:** dashboard browser, CLI, SDK, operator, workload. TLS, authentication, authorization, validation, rate limiting, and audit apply at the API boundary.
2. **Application processes:** API and workers can access decrypted values when executing authorized operations. Restrict process identities, debug/pprof endpoints, crash dumps, shell access, and memory inspection.
3. **PostgreSQL:** trusted for availability and integrity, but not confidentiality of secret values. It receives ciphertext and wrapped DEKs only. Database administrators can still inspect metadata and traffic patterns.
4. **Redis:** temporary operational state. Do not store root keys, plaintext secrets, or durable authorization truth. Configure ACLs, TLS, authentication, persistence/HA deliberately.
5. **Key provider:** holds or protects KEKs and can decrypt wrapped DEKs. Separate operator/admin privileges from application identities; scope KMS access to required key operations.
6. **Kubernetes destination cluster:** synchronized Kubernetes Secret data is plaintext to authorized Kubernetes API principals and nodes. Rivergate cannot make a Kubernetes Secret confidential from cluster administrators; require Kubernetes RBAC and encryption-at-rest controls.
7. **Observability and audit sinks:** separate access and retention. Telemetry is operational and redacted; audit is durable security evidence and excludes secret content.

## Scale and availability model

API and worker processes are stateless apart from bounded request memory; PostgreSQL, Redis, and key provider are shared services. Horizontal API scaling is safe when sessions are shared/opaque and rate-limit/job coordination is distributed. Workers scale by queue group and bounded concurrency. PostgreSQL connection pools must be sized across all replicas, not per process in isolation. Backpressure and readiness must reflect dependency health.

Initial consistency is transactional within PostgreSQL. External side effects (KMS, credential engines, Kubernetes writes) cannot be part of a PostgreSQL transaction. Represent each operation as a durable state machine with an idempotency key, explicit retry policy, timeout, and reconciliation path. Never silently report completion when an external effect is uncertain.

## Proposed repository layout

```text
cmd/{server,worker,migrate}/
internal/{identity,authorization,organization,projects,environments,secrets,versioning,crypto,keymanagement,rotation,dynamicsecrets,delivery,integrations,audit,observability,recovery,platform}/
migrations/
api/openapi/
dashboard/
operator/
deployments/{compose,helm}/
docs/{architecture,decisions,operations,security}/
```

Start the Go modules and independent build targets in Phase 1. The operator can be a separate Go module and container while retaining one monorepo. Do not create additional services or repositories before a concrete ownership/scaling requirement exists.

## Milestones and exit criteria

| Phase | Scope | Exit evidence |
|---|---|---|
| 0 Architecture | this design, ADRs, data and trust boundaries, unresolved decisions | security/key custody and tenant boundary approvals recorded |
| 1 Foundation | **Complete:** repo, config, PG/Redis clients, migrations, API/worker shells, CI, Compose, health, dashboard and tests | developer-reported PostgreSQL/Redis integration passed; all Compose services reported healthy |
| 2 Security foundation | **Implementation and developer verification complete:** audit, envelope encryption/key hierarchy, local root provider, OIDC human authentication, one-time bootstrap, hashed sessions, CSRF, tenant membership and default-deny authorization | user-reported unit/integration tests, lint, build and Compose validation passed; independent security review and bootstrap/OIDC smoke remain rollout gates |
| 3 Core secrets | **Complete:** organization/project/environment lifecycle, secrets, versions, retrieval, rollback, metadata and inherited scoped access policies | user-reported unit/integration tests, lint, build and Compose validation passed |
| 4 Delivery clients | **Implementation underway:** OpenAPI, CLI, Go SDK, personal token lifecycle and developer docs | manual API, token lifecycle, SDK, CLI and build verification pending |
| 5 Dashboard | one unified management UI | complete workflows and permission/accessibility review |
| 6 Rotation and dynamic credentials | durable worker flows and provider interfaces | retry, crash, duplicate, expiry and recovery scenarios validated |
| 7 Operator | CRDs, workload identity, reconcile and sync | envtest/Kind and upgrade/failure tests |
| 8 Operations and recovery | OTel, native observability, backup/restore | restore and key recovery exercise; operational SLOs defined |
| 9 Production deployment | hardened Compose/Helm, HA, upgrade, performance | deployment verification, security/performance review, rollback plan |

## Open decisions

See [decision register](../decisions/README.md). The product owner selected local root-key custody initially, organization-level KEKs, project-level encryption keys, unique DEKs per secret version, and hash-chained audit records with separately signed checkpoints. ADR-0006 requires fail-closed secret reads and explicitly defers break-glass to a future separately designed and authorized capability. ADR-0009 defines principal-bound, short-lived personal API tokens for Phase 4; independent machine identities remain future work. Audit retention, external checkpoint export, production database role separation, and customer RPO/RTO remain open. Phases 1–3 are complete based on developer-reported verification; Phase 4 manual verification remains pending. Independent security review and OIDC/bootstrap smoke remain broader rollout gates.

The Phase 2 scope, explicit limits and exit evidence are summarized in the [security foundation closeout](phase-2-security-foundation.md). The Phase 3 routes and access policy model are described in the [secrets API contract](secrets-api.md); the Phase 4 [API, SDK and CLI guide](../api/developer-guide.md) documents developer access.
