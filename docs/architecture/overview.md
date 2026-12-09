# Rivergate architecture overview

**Status:** Use the [product roadmap](../product-roadmap.md) for current phase and verification status. Phase 2 security sign-off remains open pending a disposable bootstrap/OIDC smoke exercise and independent review. Phase 7 Operator implementation is present, with live workload delivery and recovery exercises still open. Phase 8 automated checks were developer-reported passing on 2026-12-04; local telemetry smoke remains pending.

## Product shape

Rivergate is a modular Go monolith with a stateless HTTP API and a worker process. Both use the same internal packages and PostgreSQL schema. The React/TypeScript dashboard uses the public API for browser authentication, organization and resource workflows, ANUBIS secret/key operations, HORUS certificate lifecycle, organization-scoped OSIRIS observability, access management and audit events. System administrators have a separate platform health and recovery workspace. The Go CLI and SDK are independent clients of the public versioned API. The worker runs signed audit checkpoints, key rotation batches, static-secret replacement request scheduling, dynamic credential expiry/revocation polls and platform recovery jobs. The Kubernetes Operator is the workload delivery adapter. Kubernetes machine identities are implemented; cloud workload-identity and local-agent adapters in ADR-0014 remain planned.

PostgreSQL is the durable source of truth for tenant and identity metadata, encrypted secret versions, wrapped data keys, rotation job/schedule state, dynamic provider/lease state, and audit events. Redis currently supports dependency health and short-lived OIDC flow state; it does not deliver background jobs. Rotation and lease-expiry workers poll PostgreSQL directly; a general outbox and Redis Streams dispatcher remain later capabilities. Root key material is held by the configured key provider, never in PostgreSQL or Redis; provider connection configuration is encrypted with a DEK wrapped by the organization's KEK.

```mermaid
flowchart LR
  UI[React dashboard] -->|HTTPS /auth and /api/v1| API[Go API]
  CLI[CLI / Go SDK] -->|HTTPS /api/v1| API
  OP[Kubernetes Operator] -.-> API
  API --> AUTH[Identity and policy]
  API --> SEC[Secrets and versioning]
  SEC --> CRYPTO[Crypto and key provider]
  API --> PG[(PostgreSQL)]
  API --> REDIS[(Redis)]
  WORKER[Go worker: checkpoints, key rotation, lease expiry] --> PG
  WORKER --> AUDIT
  API --> AUDIT[Audit writer]
  CRYPTO --> LOCAL[Local key provider]
```

The Kubernetes Operator is a separately deployed API client for authorized secret delivery and HORUS certificate issuance/renewal. General Redis Streams delivery remains out of scope. OSIRIS provides tenant-filtered ANUBIS/HORUS operation and request history, API measurements, certificate lifecycle health, current alerts and shared service status. Deployment-wide Prometheus/OTLP signals remain operator integrations. Encrypted PostgreSQL/configuration backups, recovery catalog, integrity verification, isolated restore exercises and offline restore tooling are separate platform recovery capabilities; see [disaster recovery architecture](disaster-recovery.md).

### ANUBIS workload identity direction

The product direction is **ANUBIS → Workload Identity → Secret Delivery**. Applications authenticate with the runtime identity assigned by their host platform. A verified provider identity maps to a Rivergate machine principal; scoped Rivergate policies decide which values it can read. The intended delivery methods are direct SDK retrieval, a local agent, and the Kubernetes Operator. GitHub may authenticate a deployment workflow separately, but applications do not depend on GitHub at runtime.

| Integration | Runtime identity | Delivery purpose |
|---|---|---|
| AWS | EC2 instance profile, ECS task role, EKS Pod Identity or IRSA | SDK/agent secret access from AWS-hosted workloads |
| GCP | Compute Engine, GKE Workload Identity, Cloud Run identity | SDK/agent secret access from GCP-hosted workloads |
| Azure | Managed identity | SDK/agent secret access from Azure-hosted workloads |
| Kubernetes | ServiceAccount identity | Existing Operator-based synchronization; later SDK/agent access |
| Docker | Identity inherited from the host runtime | SDK/agent delivery to containerized apps; standalone Docker requires an explicit identity source |
| GitHub | Repository/ref/environment/workflow OIDC claims | Optional deployment identity only; not an application's runtime identity |

Only the Kubernetes Operator path is implemented today. The provider-neutral trust model, AWS adapter, SDK runtime credential sources, and local agent remain planned; see [ADR-0014](../decisions/0014-workload-identity-and-delivery.md).

The current Rivergate-managed local provider uses an explicitly provisioned root-key file outside PostgreSQL, Redis and the process image. External KMS/HSM adapters are future providers and will add a separate trust boundary. Root key material is never persisted in either database. The hierarchy and approved local custody model are documented in [ADR-0003](../decisions/0003-key-custody-and-bootstrap.md), [ADR-0005](../decisions/0005-tenant-isolation.md), and [key lifecycle procedures](key-lifecycle.md).

### Canonical tenant model

One deployment hosts multiple organizations. An organization is the tenant and cryptographic boundary; projects represent its products/applications; environments belong to projects; secrets and immutable versions belong to environments. An OIDC `(issuer, subject)` identifies a human, while Rivergate owns organization membership and authorization. Keycloak realms do not map automatically to Rivergate organizations: one realm can serve several tenants. Backend membership and policy checks enforce every tenant boundary.

Internal key management protects Rivergate-stored secret data. Customer-facing KMS APIs are approved ANUBIS scope; their interface and security design plus implementation remain pending. Secret rotation and cryptographic key rotation are distinct ANUBIS workflows. Neither is a separate module.

## Component boundaries

| Component | Owns | Must not own |
|---|---|---|
| `platform/auth` | local first-run administrator/password-change flow, administrator-managed OIDC, sessions, principal-bound API tokens, workload-provider trust, machine-principal mapping and short-lived exchange | secret decryption; cloud workload adapters beyond Kubernetes are planned in ADR-0014 |
| `platform/tenancy` | tenant identifier validation and shared membership/policy-binding types | tenant persistence and authorization decisions |
| `platform/authorization` | policy evaluation and resource/action decisions | UI-only enforcement |
| `anubis/secrets` | organization, project, environment, policy, secret metadata, immutable versions, retrieval, rollback, and scheduled replacement requests | root key material; external credential mutation without an approved provider |
| `anubis/encryption` | AEAD, envelope format, AAD encoding, crypto metadata validation | HTTP, SQL or tenant policy |
| `anubis/kms` and `anubis/kms/keyprovider` | key metadata and hierarchy service, resumable project/org/root rewrap, local root-key custody and wrap/unwrap adapter | secret API transport, key retirement, plaintext root-key persistence in PostgreSQL or Redis |
| `anubis/dynamic` | PostgreSQL credential provider contract, encrypted provider configuration, durable lease lifecycle and expiry/revoke worker | general KMS API, additional providers, raw credentials at rest |
| `horus` | CA hierarchy, certificate policy/lifecycle, issuer inventory, ACME DNS-01 and protected signing integration | raw signing-key export, external CA signing protocols and HSM-backed CA keys |
| `osiris` | Organization-scoped Rivergate service observability for ANUBIS and HORUS activity, API performance, health, events and alerts | customer application monitoring, platform backup/recovery ownership, ANUBIS access-audit ownership or unsafe key export |
| `platform/audit` | durable security events and integrity proofs | operational logs as audit source |
| `platform` | config, PostgreSQL/Redis clients, migrations, HTTP middleware and health | domain policy decisions |
| `internal/server`, `internal/worker` | API composition and process lifecycle; worker health, checkpoints, key rewraps, lease expiry, and scheduled replacement requests | domain rules or a claim of job processing |

Domain packages depend on interfaces, not concrete adapters. `anubis/encryption` remains independent of `anubis/secrets`, SQL, and HTTP. Composition happens in `cmd/api` and `cmd/worker`. Keep shared packages internal initially; extract only after a real deployment boundary is justified.

## Main request and data flows

### Human identity bootstrap and sign-in

1. An explicit setup command creates one local system administrator and delivers a generated or operator-configured initial password through a protected one-time channel. Store only a password verifier; require a password change before administrative actions.
2. The local administrator configures Keycloak from Rivergate's authenticated administration flow. Store the client secret only as ciphertext protected through the configured key provider; validate and version provider changes.
3. Users authenticate with Keycloak OIDC. Rivergate validates the identity and creates a Rivergate session; Keycloak remains responsible for passwords, MFA and identity lifecycle.
4. Rivergate maps the exact `(issuer, subject)` identity to organizations and roles through explicit, audited administration. Unmapped identities receive no tenant access; email does not link identities or grant roles.

**Implementation status:** local password bootstrap/forced change, database-backed encrypted OIDC provider configuration, explicit identity grants and bounded operator recovery are implemented. Manual smoke and independent security review remain outstanding. Recovery defaults to 15 minutes with a one-hour maximum. See [ADR-0008](../decisions/0008-human-authentication.md).

### Secret write

1. Authenticate the caller and resolve organization, project, environment, and action.
2. Authorize on the backend; validate path and payload size/type.
3. Resolve the organization KEK and project encryption key, allocate the next version, create a fresh random 256-bit DEK, encrypt the value with AES-256-GCM and canonical AAD, wrap the DEK through the project key, persist ciphertext and wrapped key metadata, advance the secret's current-version pointer, and append the audit event.
4. Commit. Return metadata and version identifier only. Never echo secret contents in response, logs, error text, events, or telemetry.

### Secret read

1. Authenticate and authorize against the exact resource and requested version.
2. Durably record the successful retrieval audit event before returning any plaintext. ADR-0006 requires fail-closed disclosure if that event cannot be committed; there is no secret-read audit bypass.
3. Fetch only the authorized encrypted version, unwrap its DEK via the key provider, verify AAD and GCM tag, and return the value over TLS with `Cache-Control: no-store`.
4. Scrub transient byte buffers where practical; Go does not guarantee reliable zeroization of all copies. Bound response sizes and avoid shared caches.

### Durable background workflows

Project-key rotation is implemented as a PostgreSQL-backed job. It stores job IDs, counters and a composite cursor; the worker polls and commits bounded DEK rewrap batches with their audit records. Dynamic credential leases also use PostgreSQL state as their source of truth; the worker polls due expiry/revocation state, applies the target-side revocation, then commits the lease transition and audit event. Neither workflow requires Redis job delivery. Automated checks for key rotation were developer-reported passing; the new dynamic-credential code still needs tests and manual target/recovery exercises.

A general outbox dispatcher and Redis Streams consumers are future work for workflows that need external side effects or delivery beyond PostgreSQL.

1. An API transaction will write domain state plus an outbox entry in PostgreSQL.
2. Dispatcher publishes an opaque job ID to a Redis Stream and marks the outbox entry delivered. A crash at either boundary can cause duplicate publication, so consumers must be idempotent.
3. Worker claims work, reloads authoritative job data from PostgreSQL, uses lease/attempt state and idempotency key, records progress/results in PostgreSQL, and acknowledges the stream entry only after durable completion or durable retry/dead-letter transition.
4. Redis loss is recovered by replaying undelivered/expired outbox entries. Job payloads contain identifiers and bounded non-sensitive parameters, never secret values or raw credentials.

## Trust boundaries and data classes

1. **Untrusted clients:** dashboard browser, CLI, SDK and Kubernetes Operator. TLS, authentication, authorization, validation, rate limiting, and audit apply at the API boundary.
2. **Application processes:** API and workers can access decrypted values when executing authorized operations. Restrict process identities, debug/pprof endpoints, crash dumps, shell access, and memory inspection.
3. **PostgreSQL:** trusted for availability and integrity, but not confidentiality of secret values. It receives ciphertext and wrapped DEKs only. Database administrators can still inspect metadata and traffic patterns.
4. **Redis:** temporary operational state. Do not store root keys, plaintext secrets, or durable authorization truth. Configure ACLs, TLS, authentication, persistence/HA deliberately.
5. **Key provider:** holds or protects KEKs and can decrypt wrapped DEKs. Separate operator/admin privileges from application identities; scope KMS access to required key operations.
6. **Kubernetes destination cluster:** synchronized Kubernetes Secret data is plaintext to authorized Kubernetes API principals and nodes. Rivergate cannot make a Kubernetes Secret confidential from cluster administrators; require Kubernetes RBAC and encryption-at-rest controls.
7. **Observability and audit sinks:** separate access and retention. Telemetry is operational and redacted; audit is durable security evidence and excludes secret content.

## Scale and availability model

API and worker processes are stateless apart from bounded request memory; PostgreSQL, Redis, and the local key provider are runtime dependencies. Horizontal API scaling requires shared session state and consistent protected key files. The worker runs signed audit checkpoints plus PostgreSQL-backed project-key rotation and dynamic credential expiry/revocation loops; broader queue scaling and external side-effect delivery are future concerns. PostgreSQL connection pools must be sized across all replicas, not per process in isolation. Readiness reflects required dependency health.

Initial consistency is transactional within PostgreSQL. External side effects (KMS, credential engines, Kubernetes writes) cannot be part of a PostgreSQL transaction. Represent each operation as a durable state machine with an idempotency key, explicit retry policy, timeout, and reconciliation path. Never silently report completion when an external effect is uncertain.

## Current repository layout

```text
cmd/{api,worker,migrate,bootstrap-admin,recovery-admin,root-keygen,root-key-rotate,audit-keygen}/
internal/platform/{auth,authorization,tenancy,audit,database,cache,config,httpx,logging,migrations}/
internal/anubis/{secrets,encryption,kms/keyprovider,dynamic}/
internal/osiris/observability/
internal/horus/
internal/{server,worker}/
internal/platform/migrations/sql/
api/openapi.yaml
go.mod
dashboard/
docs/{architecture,decisions,operations}/
```

The CLI, Go SDK, Kubernetes Operator, Helm chart, deployment files, and public website live in sibling repositories: `rivergate-cli`, `rivergate-sdk-go`, `rivergate-operator`, `rivergate-helm`, `rivergate-deployment`, and `rivergate-website`. The SDK package is at the root of its module. The backend remains one modular Go service with API and worker processes; repository boundaries do not imply separate runtime services.

Keep the backend as one Go module and one modular monolith. The package paths separate shared platform foundations from ANUBIS, HORUS, and OSIRIS ownership; API and worker remain process entry points over those same packages. Phase 6 currently includes project/org/root key rewrap, local and cloud root wrapping providers, PostgreSQL and Redis dynamic credentials, and scheduled static-secret replacement requests. Existing checks were developer-reported passing on 2026-12-04; the newly added adapters have only been build-checked, and provider/rotation exercises remain open. DEK-compromise re-encryption, additional dynamic providers, and a general outbox/Redis Streams system remain open.

## Milestones and exit criteria

| Phase | Scope | Exit evidence |
|---|---|---|
| 0 Architecture | this design, ADRs, data and trust boundaries, unresolved decisions | security/key custody and tenant boundary approvals recorded |
| 1 Foundation | **Complete:** repo, config, PG/Redis clients, migrations, API/worker shells, CI, Compose, health, dashboard and tests | developer-reported PostgreSQL/Redis integration passed; all Compose services reported healthy |
| 2 Security foundation | **Implementation present; sign-off incomplete:** audit, envelope encryption/key hierarchy, local root provider, default-deny authorization, local password setup, encrypted administrator-managed Keycloak, explicit identity mapping and bounded operator recovery | manually exercise bootstrap/OIDC/recovery, complete independent security review, close findings and record evidence |
| 3 Core secrets | **Complete:** organization/project/environment lifecycle, secrets, versions, retrieval, rollback, metadata and inherited scoped access policies | user-reported unit/integration tests, lint, build and Compose validation passed |
| 4 ANUBIS API, CLI and SDK | **Implementation present:** OpenAPI, CLI, Go SDK, personal token lifecycle, bootstrap/OIDC/recovery endpoints and developer docs | manual API, authentication, token lifecycle, SDK, CLI and build verification pending |
| 5 ANUBIS management dashboard | **Implementation present:** bootstrap/OIDC, workspace and tenant hierarchy, secrets and versions, key/authorization views, essential audit logs | developer-reported automated checks passed; browser workflow and permission/accessibility review remain |
| 6 ANUBIS KMS, rotation and dynamic secrets | **In progress:** customer-managed KMS, local/AWS/GCP/Azure root wrapping adapters, and PostgreSQL/Redis dynamic credential lifecycle implementations are present. Redis expiry depends on worker-side ACL deletion. | provider account and disposable-target exercises for issue/renew/revoke/expiry, worker restart, audit failure and log redaction; manual key recovery evidence; independent security review |
| 7 Kubernetes Operator | Kubebuilder, CRDs, secure auth, authorized synchronization, reconciliation/status and Helm | unit/integration, envtest/Kind, upgrade and failure/recovery tests |
| 8 OSIRIS observability | Organization-scoped ANUBIS/HORUS history, API measurements, certificate health and alerts | real signals without secret material; tenant-filtered queries; separate from audit |
| 9 ANUBIS workload identity | Provider-neutral machine identity and secret delivery through SDK, local agent and Kubernetes Operator; AWS first, then GCP and Azure | provider-specific proof validation, machine mapping, scoped authorization, SDK refresh and local delivery contracts |
| 10 HORUS PKI | ANUBIS-protected software CA keys, issuance policy, certificate lifecycle, CRL/OCSP, Let's Encrypt Cloudflare DNS-01, dashboard and Kubernetes automation | HSM/external CA signing, additional ACME/DNS providers, live egress/revocation and recovery exercises |
| 11 Platform backup and disaster recovery | Encrypted PostgreSQL/configuration backups, recovery catalog, verification, isolated restore exercise and offline restore command | cross-failure-domain replication, protected key custody, production cutover, RPO/RTO validation and recovery runbooks |
| Final hardening and release | Compose/external dependencies, Helm, HA/scaling, performance/security review, upgrade/rollback, backup/restore and release automation | tested operational and recovery procedures plus release evidence |

## Open decisions

See [decision register](../decisions/README.md) and the [product roadmap](../product-roadmap.md). The product owner selected local root-key custody initially, organization-level KEKs, project-level encryption keys, unique DEKs per secret version, hash-chained audit records with separately signed checkpoints, and local-password bootstrap followed by standards-based OIDC sign-in. Local password login is disabled after verified OIDC-admin handoff and is available only through explicit recovery activation (15-minute default, one-hour maximum). ADR-0006 requires fail-closed secret reads and defers any audit bypass to a separately reviewed and authorized design. ADR-0009 defines principal-bound personal API tokens for people; ADR-0014 defines workload identities and delivery for applications. Audit retention, external checkpoint export, production database role separation and customer RPO/RTO remain open. Phase 2 sign-off and Phase 4 manual verification remain pending. Phase 3 is already implemented and reported verified; do not repeat it.

The Phase 2 scope, explicit limits and exit evidence are summarized in the [security foundation closeout](phase-2-security-foundation.md). The Phase 3 routes and access policy model are described in the [secrets API contract](secrets-api.md); the Phase 4 [API, SDK and CLI guide](../api/developer-guide.md) documents developer access.
