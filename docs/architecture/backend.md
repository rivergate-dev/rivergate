# Backend architecture

**Status:** Phases 1–3 implementation and developer-reported verification complete. Phase 4 OpenAPI, personal API tokens, Go SDK/CLI, local password bootstrap, administrator-managed OIDC and bounded recovery are implemented; manual verification remains pending. Phase 5 API-backed dashboard and platform administration are implemented; developer-reported checks passed, while manual workflow review remains open. The developer reported the Phase 6 automated test, integration, lint, build and Compose checks passing on 2026-12-04. Manual root/org rotation, static-secret schedule, dynamic-provider target/recovery, worker-restart and audit-failure exercises remain pending. Independent security review and OIDC/bootstrap smoke remain rollout gates.

## Runtime topology

The root Go module is `github.com/rivergate-dev/rivergate` and uses `cmd/api`, `cmd/worker`, and `cmd/migrate`. The API and worker share internal packages but have separate entry points and process roles. The migration command is a one-shot deployment job; application instances never auto-run schema changes at startup. The dashboard is an independent npm package under `dashboard/`. The CLI, SDK, and Kubernetes Operator are maintained as sibling Go modules.

The foundation uses Go 1.27, [`chi` v5.4.0](https://github.com/go-chi/chi/releases) for routing, [`pgx` v5.13.0](https://github.com/jackc/pgx/blob/master/CHANGELOG.md)/`pgxpool` for PostgreSQL, [`go-redis` v9.24.1](https://github.com/redis/go-redis/releases) for Redis, and `go-oidc`/`oauth2` for human OIDC. Dependencies are pinned in `go.mod`, `go.sum`, and `dashboard/package-lock.json`; the developer reported a successful Go build before the current authentication changes. These versions were selected from upstream release information; update them through routine dependency review. Use Go `slog` for structured logs. Use explicit interfaces around infrastructure at module boundaries, without abstracting every query or adding a generic repository framework.

## Phase 1 implementation status: complete

- `internal/platform/config` loads defaults, a strict JSON config file and environment overrides; password values come from protected files and are excluded from config logging. Production rejects database TLS modes below `verify-ca`.
- `internal/platform/database` creates a bounded `pgxpool`; `internal/platform/cache` provides a Redis client and ping adapter. The API and worker expose `/health/live` and `/health/ready`.
- `internal/platform/migrations` embeds ordered SQL files, serializes migration runs with a PostgreSQL advisory lock and records SHA-256 checksums. Editing an already-applied migration is an error. Migrations are transactional and run only through `cmd/migrate`.
- `internal/platform/httpx` supplies request IDs, panic recovery, stable sanitized JSON errors and health handlers. It never logs panic values or dependency errors in health responses.
- `internal/platform/logging` initializes JSON or text `slog` output. Phase 1 contains no secret business data or key material.
- `internal/worker` serves dependency health, creates signed audit checkpoints, and polls PostgreSQL for project and hierarchy key rewraps, dynamic credential expiry/revocation, and due static-secret replacement requests.
- `dashboard/` initializes React, TypeScript, Vite, Tailwind, TanStack Query, React Router, shadcn/ui configuration, ESLint and Vitest.
- This repository CI runs core Go checks and dashboard lint/tests/build. Sibling module workflows cover CLI, SDK, and Operator builds; the deployment repository validates Compose configuration.

The developer reported successful Phase 2 unit/integration tests, lint, build, and Compose validation for the earlier implementation. Phase 2 includes audit append/read gate and signed checkpoints, cryptographic envelope/key hierarchy, local root provider, local password bootstrap, encrypted admin-configured OIDC, explicit identity/role mapping, bounded operator recovery, sessions/CSRF verifiers, tenant membership, and default-deny authorization. The revised auth path has not yet been manually verified. Phase 3 implements organization/project/environment lifecycle, secret versions and retrieval, scoped access policies, and audited soft deletion; developer-reported verification passed. Phase 4 adds a served OpenAPI document, principal-bound personal tokens, SDK, CLI, and auth lifecycle endpoints. See the [developer API guide](../api/developer-guide.md). Manual Phase 4 verification remains pending. Phase 5 provides API-backed dashboard workflows and platform administration; developer-reported checks passed, while manual workflow review is open. The developer reported Phase 6 automated checks passing on 2026-12-04. Manual key-rotation, static-secret schedule, provider recovery and worker-restart exercises remain open. Independent security review and an end-to-end local-password-to-Keycloak smoke remain rollout gates.

## Dependency direction

```text
HTTP / worker adapters -> application use cases -> domain packages
                                  |                 |
                                  +-> interfaces <-+
                                          ^
                             PostgreSQL / Redis / local key provider
```

Keep this as one Go module and one modular monolith: module ownership is reflected in package paths and internal interfaces, not separate binaries or service deployments. Shared platform packages support the product modules; module implementation packages do not get copied into a second infrastructure layer.

Domain types must not import HTTP, Redis, pgx, or vendor SDKs. The ANUBIS encryption package exposes byte-oriented encrypt/decrypt and key-provider contracts, and accepts an explicit immutable context for AAD. It does not decide whether a caller may access a secret. Authorization occurs before the operation and is independently tested.

Recommended internal package responsibilities:

- `platform/auth`: human OIDC, sessions, personal API tokens, workload-provider trust, machine-principal mappings and short-lived workload token exchange. Cloud adapters are planned in ADR-0014.
- `platform/tenancy`: shared tenant identifier validation and membership/policy-binding data types; tenant operations remain implemented by the auth store until extracted behind a stable service boundary.
- `platform/authorization`: normalized principal/resource/action checks, role bindings, policy evaluation and decision reason codes.
- `platform/audit`: append-only event API, signing and integrity verification.
- `platform/database` and `platform/cache`: PostgreSQL and Redis adapters.
- `anubis/secrets`: organizations, projects, environments, secret/version workflows, HTTP routes and scheduled replacement requests.
- `anubis/encryption`: envelope format, AES-GCM, canonical AAD, bounds and wrapping primitives.
- `anubis/kms` and `anubis/kms/keyprovider`: key metadata/hierarchy service, project/org/root rewrap jobs, organization KEK access for provider-config wrapping, deployment root pinning and local root-key provider. External KMS/HSM adapters remain future work.
- `anubis/dynamic`: provider interface, PostgreSQL adapter, encrypted target configuration and durable lease lifecycle. Additional providers remain future work.
- `osiris/observability`: organization-scoped ANUBIS/HORUS activity, API measurements, certificate lifecycle health, alerts and shared service status. Platform backup orchestration and restore verification are owned by `platform/recovery`.
- `horus`: CA policy, ANUBIS-backed signing orchestration, certificate inventory, renewal/revocation, CRL/OCSP and Cloudflare DNS-01 ACME operations. The sibling Kubernetes Operator handles leaf key generation and TLS Secret delivery. Current implementation limits are in [ADR-0015](../decisions/0015-horus-pki.md).
- `platform/httpx`, `platform/logging`, `platform/config` and `platform/migrations`: shared runtime plumbing. The existing migration directory remains embedded here so forward-only checksums and migration identity stay intact.
- `server` and `worker`: process composition and lifecycle; module packages own domain rules.

There is no generic event bus/outbox package yet. Add `platform/events` only with a concrete event-delivery contract; audit records remain a separate durable security stream.

## API contract

Public resource paths are rooted at `/api/v1`. The canonical OpenAPI 3.1 document is [`api/openapi.yaml`](../../api/openapi.yaml), also served from `/openapi.yaml`. Phase 3 resource behavior and storage invariants are described in [secrets-api.md](secrets-api.md); CLI, SDK and authentication usage are in the [developer guide](../api/developer-guide.md). Example resource shape:

```text
POST   /api/v1/organizations
GET    /api/v1/organizations
GET    /api/v1/organizations/{org}
PUT    /api/v1/organizations/{org}
GET    /api/v1/organizations/{org}/members
POST   /api/v1/organizations/{org}/members
DELETE /api/v1/organizations/{org}/members/{principal}
GET    /api/v1/organizations/{org}/policies?scope_type=...&scope_id=...
POST   /api/v1/organizations/{org}/policies
DELETE /api/v1/organizations/{org}/policies/{binding}
GET    /api/v1/organizations/{org}/keys
GET    /api/v1/organizations/{org}/audit?before=...&limit=...
GET    /api/v1/organizations/{org}/projects
POST   /api/v1/organizations/{org}/projects
GET    /api/v1/organizations/{org}/projects/{project}
PUT    /api/v1/organizations/{org}/projects/{project}
DELETE /api/v1/organizations/{org}/projects/{project}
GET    /api/v1/organizations/{org}/projects/{project}/environments
POST   /api/v1/organizations/{org}/projects/{project}/environments
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}
PUT    /api/v1/organizations/{org}/projects/{project}/environments/{env}
DELETE /api/v1/organizations/{org}/projects/{project}/environments/{env}
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets
POST   /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}
PUT    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}
DELETE /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/versions
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/versions/{version}
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/value
POST   /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/rollback
```

The list and metadata endpoints never include values. Retrieval is a distinct explicit operation and requires a specific authorization action. Secret values are in request/response bodies only, never path, query, headers, logs, or error text. The API uses bounded cursor/limit pagination and tenant-scoped queries. Idempotency keys and broader cursor support remain follow-up work.

Return a stable error envelope (`code`, safe `message`, `request_id`, optional field errors). Do not reveal whether a resource exists across an unauthorized tenant boundary; use a consistent not-found/denied policy. Include a request/correlation ID, apply authentication then authorization then validation/use case, and add an audit record for security-relevant outcomes. Rate limits are per principal and source with stricter limits on auth and secret reads.

For responses containing values, set `Cache-Control: no-store`, disable intermediary caching, cap body sizes, and ensure tracing/logging middleware does not capture bodies. Use TLS at ingress and service-to-service boundaries. The API must not treat CORS or frontend route visibility as authorization.

## Identity and authorization flow

Resolve a principal from a verified browser session, personal API token or validated workload token. Personal tokens map to a Rivergate human principal; workload tokens map to a distinct machine principal from a trusted provider identity mapping. The implemented Kubernetes mapping binds cluster, namespace, ServiceAccount name and UID; additional provider mappings are planned in [ADR-0014](../decisions/0014-workload-identity-and-delivery.md). Machine organization membership is association-only; explicit scoped policy bindings grant workload permissions. Every protected use case receives an explicit actor, tenant, resource, action, and request ID; use cases must not infer tenant context from an untrusted path alone. Check access to organization, project, environment and operation. Query predicates include organization and parent IDs even after policy evaluation.

Initial policy model: RBAC roles with scoped bindings (organization, project, environment, secret) and a small explicit action set. Project permissions inherit to environments and secrets; environment permissions inherit to secrets. Add condition language only when concrete product requirements justify it. Default deny; separate read-metadata from read-value, create/update/delete, version rollback, key admin, policy admin, and audit access. Administrative override is explicit, audited, and not implied by a frontend role label.

Dashboard auth should use secure, HttpOnly, SameSite cookies over TLS and CSRF protection for state-changing browser requests. Do not store long-lived access tokens in browser local storage. Phase 4 personal tokens are principal-bound, high-entropy, expiring within 90 days, revocable and shown once; persist a verifier/hash, not the raw token. These tokens inherit the principal's policies and do not provide independent service scopes. OIDC provider metadata is stored in Rivergate and its client secret is encrypted; validate discovery and the exact callback URL before replacing provider configuration.

## Transaction and error boundaries

Use PostgreSQL transactions for version creation, current-version pointer update, and audit event. Root wrapping can use the local provider or external AWS, Google Cloud and Azure KMS adapters; project/org/root key rewrap, dynamic lease expiry, and due static-secret replacement requests are PostgreSQL-backed worker workflows. Static requests are identifiers only; they do not mutate external credentials. Provider calls run outside long-lived SQL transactions; reservation/finalization, hashed idempotency state, retries and audit events are durable in PostgreSQL. General outbox workflows are not implemented. External provider account and recovery exercises remain pending; reconcile uncertain outcomes rather than guessing.

Errors are typed at module boundaries and mapped once to the API contract. Include wrapped cause only in protected internal logs; client messages are static/sanitized. Never ignore errors from audit, cryptography, authorization, migration, transaction commit, or job acknowledgement.

## Worker and future jobs

The worker exposes health, creates signed audit checkpoints, processes bounded project-key DEK rewrap batches, and polls PostgreSQL for due dynamic credential expiry/revocation. Lease processing uses durable worker leases and retry state, with state transitions and audit events committed together; it does not use Redis Streams. Other asynchronous workflows must follow [ADR-0004](../decisions/0004-durable-jobs-and-redis.md) after implementation approval.

## Configuration and process lifecycle

Load environment and optional validated config file into typed structs. Reject missing required settings and unsafe combinations on startup. No sample default credential, production debug mode, or implicit software key in source. Separate config (non-secret) from secret material (mounted file, workload identity or KMS). Redact sensitive config fields from diagnostics.

On shutdown, stop accepting work, drain in-flight HTTP requests and stop background loops before closing Redis and PostgreSQL pools. Liveness means process can make progress; readiness reports required dependency health. Rotation-job backlog and last-success health reporting remain future improvements.

## API evolution

Version public routes and schemas. `api/openapi.yaml` is the canonical public contract; the current Go SDK is handwritten and should gain conformance checks as the API stabilizes. Additive changes are preferred; breaking changes require a new version and a deprecation period. Encryption-at-rest format version is separate from public API version. Audit event schemas are versioned; queued-job schema/versioning will be added if and when the job runner is implemented.

## Phase 2 audit track

The approved audit semantics are specified in [`audit.md`](audit.md): PostgreSQL is the durable store; successful secret reads fail closed unless the matching event commits; hash-chain events are append-only; and separately protected keys sign periodic checkpoints. No audit-failure bypass for secret reads is implemented or approved. Later secret-read use cases must use the provided audit gate before returning bytes. Local authentication recovery is separate and follows ADR-0008. Developer-reported test runs predate the current Phase 2 changes. The new unit and integration tests must be run by the developer, followed by independent security review.
