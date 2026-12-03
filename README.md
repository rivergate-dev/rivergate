# Rivergate

Rivergate is an open-source secrets management platform. The repository is at the Phase 1 engineering foundation milestone; product features are built incrementally after their security architecture is reviewed.

## Repository layout

- `cmd/server`, `cmd/worker`, `cmd/migrate`: independent Go process entry points.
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

Not implemented yet: authentication, tenant/domain APIs, secret storage, key-provider implementation, durable job handlers, Kubernetes Operator, production Helm charts, external checkpoint export/WORM storage, or production-readiness guarantees. Phase 2 audit code supplies a fail-closed read gate, but no secret endpoint exists yet to call it.

The Phase 2 audit slice implements PostgreSQL append-only audit events, hash chaining, a fail-closed secret-read gate, and signed checkpoints. Secret reads must fail closed if their audit event cannot be durably committed. Phase 2 does not include break-glass; any future capability requires a separate security design and explicit authorization.

Security architecture decisions are recorded in the [ADR register](docs/decisions/README.md). In particular, root key material is never stored in PostgreSQL or Redis; no root key is loaded by the Phase 1 processes.
