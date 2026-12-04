# Rivergate

Rivergate is an open-source secrets management platform. Phases 1–3 are implemented and developer-verified based on the developer's reported checks. Phase 4 API, Go SDK, CLI and developer documentation are implemented and awaiting manual verification.

## Repository layout

- `cmd/server`, `cmd/worker`, `cmd/migrate`, `cmd/root-keygen`, `cmd/audit-keygen`, `cmd/bootstrap-admin`, `cmd/rivergate`: Go processes, provisioning commands and public API CLI.
- `api/openapi.yaml`, `sdk/go/rivergate`: canonical OpenAPI contract and Go SDK.
- `internal/`: configuration, platform adapters, identity, authorization, cryptography, key management and secret API modules.
- `internal/platform/migrations/sql`: ordered, embedded PostgreSQL migrations.
- `dashboard/`: React, TypeScript, Vite, Tailwind CSS, TanStack Query and routing foundation.
- `docs/architecture`, `docs/decisions`: system design and accepted ADRs.
- `docs/operations`: local development and operational guidance.
- `deployments`: Docker Compose development stack; Helm packaging is a later milestone.

## Local development

```sh
make dev-init
make up
```

See [local development](docs/operations/development.md) for prerequisites, configuration, tests, migrations and cleanup.

## Phase 1 status: complete

Implemented and runtime-verified foundation: Go module and process layout, validated JSON/environment configuration, PostgreSQL and Redis clients, checksummed SQL migration runner, structured logging, sanitized error handling, liveness/readiness endpoints, React dashboard shell, Docker Compose development environment, CI checks and unit/integration test scaffolding. PostgreSQL/Redis integration tests passed, and the API, worker, PostgreSQL, Redis and dashboard containers reported healthy in the local Compose run.

## Phase 2 status: implementation and developer verification complete

Implemented foundations include AES-256-GCM envelopes and canonical AAD, versioned local root-key custody, wrapped organization/project key hierarchy, OIDC human sign-in, one-time local bootstrap, hashed sessions and CSRF verifiers, tenant memberships and default-deny authorization, and append-only hash-chained audit records with signed checkpoints. Developer verification passed for unit/integration tests, lint, build and Compose validation. Independent security review and a disposable OIDC/bootstrap smoke exercise remain gates before broader rollout.

Phase 2 excludes machine identities, external KMS/HSM adapters, automated key rotation/rewrap, external checkpoint export/WORM integration, break-glass and production deployment guarantees. A future break-glass capability requires a separate security design and explicit authorization.

## Phase 3 status: complete

The API supports organization, project, environment and secret lifecycle operations; scoped access policies; immutable encrypted versions; metadata-only listing; historical retrieval; rollback-as-new-version; soft deletion; tenant-scoped SQL; and fail-closed audited value reads. The developer reported passing unit/integration tests, lint, build and Compose validation. See the [secrets API contract](docs/architecture/secrets-api.md). The dashboard is Phase 5, and rotation and dynamic credentials are Phase 6. Retention enforcement and purge workflows remain later work.

## Phase 4 status: implementation complete; manual verification pending

Phase 4 adds the served OpenAPI 3.1 contract, expiring personal API token lifecycle, bearer authentication for public API routes, a Go SDK and a Go CLI. Tokens are bound to a signed-in OIDC principal and inherit that identity's policies. See the [API, SDK and CLI developer guide](docs/api/developer-guide.md) and [ADR-0009](docs/decisions/0009-personal-api-tokens.md). The CLI is built to `bin/rivergate` by `make build`. The developer will run Phase 4 verification manually before the next phase.

For local OIDC setup, configure `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET_FILE`, and `OIDC_REDIRECT_URL`. Apply migrations, start the stack, then explicitly issue the initial administrator credential with `make bootstrap-admin`. It writes to `.dev/secrets/bootstrap_admin_token`; the credential is never printed. Sign in through `/auth/oidc/login`, then submit that value once to `POST /auth/bootstrap/claim` with the session CSRF token. See [human authentication and local bootstrap](docs/decisions/0008-human-authentication.md) and [development instructions](docs/operations/development.md).

Security decisions are recorded in the [ADR register](docs/decisions/README.md). Root key material is never stored in PostgreSQL or Redis. Independent review and the OIDC/bootstrap smoke exercise remain required before broader rollout.

See the [Phase 2 security foundation closeout](docs/architecture/phase-2-security-foundation.md) for implemented scope, limits and exit evidence.
