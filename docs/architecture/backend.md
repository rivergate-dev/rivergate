# Backend architecture

**Status:** Revised design; Phase 1 foundation complete. Phase 2 implementation is in place, with developer verification and security review pending.

## Runtime topology

The root Go module is `github.com/rivergate-dev/rivergate` and uses `cmd/server`, `cmd/worker`, and `cmd/migrate`. The API and worker share internal packages but have separate entry points and process roles. The migration command is a one-shot deployment job; application instances never auto-run schema changes at startup. The dashboard is an independent npm package under `dashboard/`; the Kubernetes Operator will receive a separate Go module when its milestone starts.

The foundation uses Go 1.27, [`chi` v5.4.0](https://github.com/go-chi/chi/releases) for routing, [`pgx` v5.13.0](https://github.com/jackc/pgx/blob/master/CHANGELOG.md)/`pgxpool` for PostgreSQL, [`go-redis` v9.24.1](https://github.com/redis/go-redis/releases) for Redis, and `go-oidc`/`oauth2` for human OIDC. Dependencies are pinned in `go.mod` and `dashboard/package-lock.json`; Go checksum updates are pending developer dependency resolution. These versions were selected from upstream release information; update them through routine dependency review. Use Go `slog` for structured logs. Use explicit interfaces around infrastructure at module boundaries, without abstracting every query or adding a generic repository framework.

## Phase 1 implementation status: complete

- `internal/config` loads defaults, a strict JSON config file and environment overrides; password values come from protected files and are excluded from config logging. Production rejects database TLS modes below `verify-ca`.
- `internal/platform/postgres` creates a bounded `pgxpool`; `internal/platform/redispool` provides a Redis client and ping adapter. The API and worker expose `/health/live` and `/health/ready`.
- `internal/platform/migrations` embeds ordered SQL files, serializes migration runs with a PostgreSQL advisory lock and records SHA-256 checksums. Editing an already-applied migration is an error. Migrations are transactional and run only through `cmd/migrate`.
- `internal/platform/httpx` supplies request IDs, panic recovery, stable sanitized JSON errors and health handlers. It never logs panic values or dependency errors in health responses.
- `internal/platform/logging` initializes JSON or text `slog` output. Phase 1 contains no secret business data or key material.
- `internal/worker` is a process/health shell with no registered job handlers. It is not a functional job runner yet.
- `dashboard/` initializes React, TypeScript, Vite, Tailwind, TanStack Query, React Router, shadcn/ui configuration, ESLint and Vitest.
- CI runs Go tests/vet/build, dashboard lint/tests/build and Compose configuration validation.

The developer ran the PostgreSQL/Redis integration target successfully and reported healthy PostgreSQL, Redis, API, worker and dashboard containers. Phase 1 is complete. Phase 2 now includes audit append/read gate and signed checkpoints, cryptographic envelope/key hierarchy, local root provider, OIDC human sign-in, one-time bootstrap, hashed sessions/CSRF verifiers, tenant membership, and default-deny authorization. Secret APIs have not started. Developer verification and independent security review remain Phase 2 exit conditions.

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

- `identity`: login/OIDC, sessions, API tokens, machine identities, membership lookup.
- `authorization`: normalized principal/resource/action checks, role bindings, policy evaluation and decision reason codes.
- `organization`, `projects`, `environments`: tenant hierarchy and lifecycle invariants.
- `secrets`: metadata and secret-value operations; depends on versioning, crypto, policy and audit interfaces.
- `versioning`: immutable version allocation, current pointer and rollback-as-new-version semantics.
- `crypto`: envelope format, AES-GCM, canonical AAD, format migrations, bounds and key interfaces.
- `keymanagement`: KEK metadata and provider adapter; scheduled rotate/rewrap/revoke state machines.
- `rotation`, `dynamicsecrets`: workflow state and provider contracts; credentials remain transient and are not put in generic job payloads.
- `audit`: append-only event API and integrity verification.
- `platform`: validated config, SQL pool, Redis pool, HTTP middleware, shutdown and instrumentation.

## API contract

Public paths are rooted at `/api/v1`; public behavior is specified in checked-in OpenAPI. All client apps use this contract. Example resource shape:

```text
GET    /api/v1/organizations/{org}/projects
GET    /api/v1/organizations/{org}/projects/{project}/environments
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets
POST   /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}
GET    /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/versions
POST   /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/versions
POST   /api/v1/organizations/{org}/projects/{project}/environments/{env}/secrets/{secret}/rollback
```

The list and metadata endpoints never include values. Retrieval is a distinct explicit operation and requires a specific authorization action. Secret values are in request/response bodies only, never path, query, headers, logs, or error text. Create/update use `Idempotency-Key` for safe client retries. List APIs use opaque cursor pagination, stable ordering, bounded page sizes, and tenant-scoped queries.

Return a stable error envelope (`code`, safe `message`, `request_id`, optional field errors). Do not reveal whether a resource exists across an unauthorized tenant boundary; use a consistent not-found/denied policy. Include a request/correlation ID, apply authentication then authorization then validation/use case, and add an audit record for security-relevant outcomes. Rate limits are per principal and source with stricter limits on auth and secret reads.

For responses containing values, set `Cache-Control: no-store`, disable intermediary caching, cap body sizes, and ensure tracing/logging middleware does not capture bodies. Use TLS at ingress and service-to-service boundaries. The API must not treat CORS or frontend route visibility as authorization.

## Identity and authorization flow

Resolve a principal from a verified session, access token, or workload identity. Normalize its organization memberships and machine scopes. Every protected use case receives an explicit actor, tenant, resource, action, and request ID; use cases must not infer tenant context from an untrusted path alone. Check access to organization, project, environment and operation. Query predicates include organization and parent IDs even after policy evaluation.

Initial policy model: RBAC roles with scoped bindings (organization, project, environment) and a small explicit action set. Add condition language only when concrete product requirements justify it. Default deny; separate read-metadata from read-value, create/update/delete, version rollback, key admin, policy admin, and audit access. Administrative override is explicit, audited, and not implied by a frontend role label.

Dashboard auth should use secure, HttpOnly, SameSite cookies over TLS and CSRF protection for state-changing browser requests. Do not store long-lived access tokens in browser local storage. Machine tokens are high-entropy, scoped, expiring, revocable and shown once; persist a verifier/hash, not the raw token. OIDC issuer/client settings are explicit configuration, and redirect URI allowlists are exact.

## Transaction and error boundaries

Use PostgreSQL transactions for version creation, current-version pointer update, idempotency result, audit event, and outbox creation where applicable. Keep external KMS calls outside long-running SQL transactions when possible; reserve the version/job state, perform bounded KMS work, then finalize with a compare-and-swap state transition. If failure leaves an uncertain outcome, record a recoverable state and reconcile rather than guessing.

Errors are typed at module boundaries and mapped once to the API contract. Include wrapped cause only in protected internal logs; client messages are static/sanitized. Never ignore errors from audit, cryptography, authorization, migration, transaction commit, or job acknowledgement.

## Workers and idempotency

Workers consume Redis Streams with consumer groups, acknowledgements, pending-entry recovery, bounded retry, and dead-letter handling. PostgreSQL outbox/job rows remain authoritative. A job has a stable ID, kind/version, tenant scope, non-secret payload, state, attempt, available-at, lease owner/expiry, idempotency key, timestamps and sanitized failure code. Consumer effects are guarded by a unique idempotency key and state transition compare-and-swap. Keep side effects small and resumable. Secret rotation plugins must use provider-supported idempotency or an explicit discover/reconcile step before retrying credentials.

## Configuration and process lifecycle

Load environment and optional validated config file into typed structs. Reject missing required settings and unsafe combinations on startup. No sample default credential, production debug mode, or implicit software key in source. Separate config (non-secret) from secret material (mounted file, workload identity or KMS). Redact sensitive config fields from diagnostics.

On shutdown, stop accepting work, drain in-flight HTTP requests, stop claiming jobs, finish or release leases, flush telemetry within a deadline, close Redis and PostgreSQL pools. Liveness means process can make progress; readiness means required dependencies/configuration are usable. Worker health includes queue/lease progress without exposing payloads.

## API evolution

Version public routes and schemas. OpenAPI is the source of truth for public request/response types; generated clients are checked for drift. Additive changes are preferred; breaking changes require a new version and a deprecation period. Encryption-at-rest format version is separate from public API version. Audit event schemas and queued job schema include explicit versions and upgrade handling.

## Phase 2 audit track

The approved audit semantics are specified in [`audit.md`](audit.md): PostgreSQL is the durable store; successful secret reads fail closed unless the matching event commits; hash-chain events are append-only; and separately protected keys sign periodic checkpoints. No bounded break-glass mode is implemented. Later secret-read use cases must use the provided audit gate before returning bytes. Developer-reported test runs predate the current Phase 2 changes. The new unit and integration tests must be run by the developer, followed by independent security review.
