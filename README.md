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

Not implemented in Phase 1: authentication, tenant/domain APIs, secret storage, key-provider implementation, audit engine, durable job handlers, Kubernetes Operator, production Helm charts, or production-readiness guarantees.

Security architecture decisions are recorded in the [ADR register](docs/decisions/README.md). In particular, root key material is never stored in PostgreSQL or Redis; no root key is loaded by the Phase 1 processes.
