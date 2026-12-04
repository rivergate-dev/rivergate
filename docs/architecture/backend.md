# Backend architecture

**Status:** Phases 1–3 implementation and developer-reported verification complete. Phase 4 OpenAPI, personal API tokens, Go SDK and CLI are implemented; manual verification remains pending. Independent security review and OIDC/bootstrap smoke remain rollout gates.

## Runtime topology

The root Go module is `github.com/rivergate-dev/rivergate` and uses `cmd/server`, `cmd/worker`, and `cmd/migrate`. The API and worker share internal packages but have separate entry points and process roles. The migration command is a one-shot deployment job; application instances never auto-run schema changes at startup. The dashboard is an independent npm package under `dashboard/`; the Kubernetes Operator will receive a separate Go module when its milestone starts.

The foundation uses Go 1.27, [`chi` v5.4.0](https://github.com/go-chi/chi/releases) for routing, [`pgx` v5.13.0](https://github.com/jackc/pgx/blob/master/CHANGELOG.md)/`pgxpool` for PostgreSQL, [`go-redis` v9.24.1](https://github.com/redis/go-redis/releases) for Redis, and `go-oidc`/`oauth2` for human OIDC. Dependencies are pinned in `go.mod`, `go.sum`, and `dashboard/package-lock.json`; the developer reported a successful Go build after resolving dependency checksums. These versions were selected from upstream release information; update them through routine dependency review. Use Go `slog` for structured logs. Use explicit interfaces around infrastructure at module boundaries, without abstracting every query or adding a generic repository framework.

## Phase 1 implementation status: complete

- `internal/config` loads defaults, a strict JSON config file and environment overrides; password values come from protected files and are excluded from config logging. Production rejects database TLS modes below `verify-ca`.
- `internal/platform/postgres` creates a bounded `pgxpool`; `internal/platform/redispool` provides a Redis client and ping adapter. The API and worker expose `/health/live` and `/health/ready`.
- `internal/platform/migrations` embeds ordered SQL files, serializes migration runs with a PostgreSQL advisory lock and records SHA-256 checksums. Editing an already-applied migration is an error. Migrations are transactional and run only through `cmd/migrate`.
- `internal/platform/httpx` supplies request IDs, panic recovery, stable sanitized JSON errors and health handlers. It never logs panic values or dependency errors in health responses.
- `internal/platform/logging` initializes JSON or text `slog` output. Phase 1 contains no secret business data or key material.
- `internal/worker` is a process/health shell with no registered job handlers. It is not a functional job runner yet.
- `dashboard/` initializes React, TypeScript, Vite, Tailwind, TanStack Query, React Router, shadcn/ui configuration, ESLint and Vitest.
- CI runs Go tests/vet/build, dashboard lint/tests/build and Compose configuration validation.

The developer reported successful Phase 2 unit/integration tests, lint, build, and Compose validation. Phase 2 includes audit append/read gate and signed checkpoints, cryptographic envelope/key hierarchy, local root provider, OIDC human sign-in, one-time bootstrap, hashed sessions/CSRF verifiers, tenant membership, and default-deny authorization. Phase 3 implements organization/project/environment lifecycle, secret versions and retrieval, scoped access policies, and audited soft deletion; developer-reported verification passed. Phase 4 adds a served OpenAPI document, principal-bound personal tokens, SDK, and CLI. See the [developer API guide](../api/developer-guide.md). Manual Phase 4 verification remains pending. Dashboard workflows, rotation, dynamic credentials, and retention/purge are later roadmap work. Independent security review and OIDC/bootstrap smoke remain rollout gates.

## Dependency direction

```text
HTTP / worker adapters -> application use cases -> domain packages
                                  |                 |
                                  +-> interfaces <-+
                                          ^
                             PostgreSQL / Redis / KMS adapters
```

Domain types must not import HTTP, Redis, pgx, or vendor SDKs. The crypto package exposes byte-oriented encrypt/decrypt and key-provider contracts, and accepts an explicit immutable context for AAD. It does not decide whether a caller may access a secret. Authorization occurs before the operation and is independently tested.

Recommended internal package responsibilities:

- `identity`: login/OIDC, sessions, personal API tokens, membership lookup. Independent machine identities remain deferred.
- `authorization`: normalized principal/resource/action checks, role bindings, policy evaluation and decision reason codes.
- `secrets`: the Phase 3 feature module for organization, project, environment, policy and secret use cases. It stays one Go package, grouped by resource in files, while the domain is small; extract a package only when a stable interface and independent ownership justify it.
- `versioning`: immutable version allocation, current pointer and rollback-as-new-version semantics.
- `crypto`: envelope format, AES-GCM, canonical AAD, format migrations, bounds and key interfaces.
- `keymanagement`: KEK metadata and provider adapter; scheduled rotate/rewrap/revoke state machines.
- `rotation`, `dynamicsecrets`: workflow state and provider contracts; credentials remain transient and are not put in generic job payloads.
- `audit`: append-only event API and integrity verification.
- `platform`: validated config, SQL pool, Redis pool, HTTP middleware, shutdown and instrumentation.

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

Resolve a principal from a verified browser session or personal API token. Phase 4 tokens map to an existing OIDC human principal; independent workload identities and machine scopes remain future work. Every protected use case receives an explicit actor, tenant, resource, action, and request ID; use cases must not infer tenant context from an untrusted path alone. Check access to organization, project, environment and operation. Query predicates include organization and parent IDs even after policy evaluation.

Initial policy model: RBAC roles with scoped bindings (organization, project, environment, secret) and a small explicit action set. Project permissions inherit to environments and secrets; environment permissions inherit to secrets. Add condition language only when concrete product requirements justify it. Default deny; separate read-metadata from read-value, create/update/delete, version rollback, key admin, policy admin, and audit access. Administrative override is explicit, audited, and not implied by a frontend role label.

Dashboard auth should use secure, HttpOnly, SameSite cookies over TLS and CSRF protection for state-changing browser requests. Do not store long-lived access tokens in browser local storage. Phase 4 personal tokens are principal-bound, high-entropy, expiring within 90 days, revocable and shown once; persist a verifier/hash, not the raw token. These tokens inherit the principal's policies and do not provide independent service scopes. OIDC issuer/client settings are explicit configuration, and redirect URI allowlists are exact.

## Transaction and error boundaries

Use PostgreSQL transactions for version creation, current-version pointer update, and audit event. Keep external KMS calls outside long-running SQL transactions when possible; reserve the version/job state, perform bounded KMS work, then finalize with a compare-and-swap state transition. If failure leaves an uncertain outcome, record a recoverable state and reconcile rather than guessing. The local-only Phase 3 slice does not yet include external KMS calls, idempotency records, or outbox workflows.

Errors are typed at module boundaries and mapped once to the API contract. Include wrapped cause only in protected internal logs; client messages are static/sanitized. Never ignore errors from audit, cryptography, authorization, migration, transaction commit, or job acknowledgement.

## Workers and idempotency

Workers consume Redis Streams with consumer groups, acknowledgements, pending-entry recovery, bounded retry, and dead-letter handling. PostgreSQL outbox/job rows remain authoritative. A job has a stable ID, kind/version, tenant scope, non-secret payload, state, attempt, available-at, lease owner/expiry, idempotency key, timestamps and sanitized failure code. Consumer effects are guarded by a unique idempotency key and state transition compare-and-swap. Keep side effects small and resumable. Secret rotation plugins must use provider-supported idempotency or an explicit discover/reconcile step before retrying credentials.

## Configuration and process lifecycle

Load environment and optional validated config file into typed structs. Reject missing required settings and unsafe combinations on startup. No sample default credential, production debug mode, or implicit software key in source. Separate config (non-secret) from secret material (mounted file, workload identity or KMS). Redact sensitive config fields from diagnostics.

On shutdown, stop accepting work, drain in-flight HTTP requests, stop claiming jobs, finish or release leases, flush telemetry within a deadline, close Redis and PostgreSQL pools. Liveness means process can make progress; readiness means required dependencies/configuration are usable. Worker health includes queue/lease progress without exposing payloads.

## API evolution

Version public routes and schemas. `api/openapi.yaml` is the canonical public contract; the current Go SDK is handwritten and should gain conformance checks as the API stabilizes. Additive changes are preferred; breaking changes require a new version and a deprecation period. Encryption-at-rest format version is separate from public API version. Audit event schemas and queued job schema include explicit versions and upgrade handling.

## Phase 2 audit track

The approved audit semantics are specified in [`audit.md`](audit.md): PostgreSQL is the durable store; successful secret reads fail closed unless the matching event commits; hash-chain events are append-only; and separately protected keys sign periodic checkpoints. No bounded break-glass mode is implemented. Later secret-read use cases must use the provided audit gate before returning bytes. Developer-reported test runs predate the current Phase 2 changes. The new unit and integration tests must be run by the developer, followed by independent security review.
