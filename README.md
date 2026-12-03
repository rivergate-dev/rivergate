# Rivergate

Rivergate is an open-source secrets management platform. Phase 1 is complete. Phase 2 security foundations are implemented and awaiting developer verification and independent security review; core secret APIs have not started.

## Repository layout

- `cmd/server`, `cmd/worker`, `cmd/migrate`, `cmd/root-keygen`, `cmd/audit-keygen`, `cmd/bootstrap-admin`: Go process and explicit credential provisioning commands.
- `internal/`: configuration, platform adapters, health routes and application process shells.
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

## Phase 2 status: implementation complete; verification and review pending

Implemented foundations include AES-256-GCM envelopes and canonical AAD, versioned local root-key custody, wrapped organization/project key hierarchy, OIDC human sign-in, one-time local bootstrap, hashed sessions and CSRF verifiers, tenant memberships and default-deny authorization, and append-only hash-chained audit records with signed checkpoints. No secret-value endpoint exists yet; future reads must use the audit gate and must not return bytes before the matching event commits durably.

Phase 2 excludes machine identities, external KMS/HSM adapters, automated key rotation/rewrap, external checkpoint export/WORM integration, break-glass, secret APIs and production deployment guarantees. A future break-glass capability requires a separate security design and explicit authorization.

For local OIDC setup, configure `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET_FILE`, and `OIDC_REDIRECT_URL`. Apply migrations, start the stack, then explicitly issue the initial administrator credential with `make bootstrap-admin`. It writes to `.dev/secrets/bootstrap_admin_token`; the credential is never printed. Sign in through `/auth/oidc/login`, then submit that value once to `POST /auth/bootstrap/claim` with the session CSRF token. See [human authentication and local bootstrap](docs/decisions/0008-human-authentication.md) and [development instructions](docs/operations/development.md).

Security decisions are recorded in the [ADR register](docs/decisions/README.md). Root key material is never stored in PostgreSQL or Redis. Phase 3 must wait until the developer-run verification and independent security review are complete.

See the [Phase 2 security foundation closeout](docs/architecture/phase-2-security-foundation.md) for implemented scope, limits and exit evidence.
