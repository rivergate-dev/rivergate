# Local development

Phase 1 provides the API/worker process shells, PostgreSQL and Redis connectivity, versioned SQL migration runner, health routes, and a React dashboard shell. Secret storage, identity, key management, job handlers and production deployment are not implemented yet.

## Prerequisites

- Go 1.27 or newer in the 1.27 release line.
- Node.js 26 and npm.
- Docker Engine with Docker Compose v2 or newer.
- OpenSSL for local-only random credential generation.

## Start the local stack

```sh
make dev-init
make up
```

`dev-init` creates random PostgreSQL and Redis credentials under `.dev/secrets` and records only local numeric user/group IDs in `.env`. Secret values are never printed. Both paths are git-ignored. The generated credentials are for this local Compose environment only. The stack binds its published ports to loopback.

Open the dashboard at `http://127.0.0.1:5173` and the API liveness endpoint at `http://127.0.0.1:8080/health/live`. Readiness at `/health/ready` checks PostgreSQL and Redis. The migration service runs before API and worker startup. The Phase 1 worker has no job handlers; its health endpoint reports dependency readiness only.

Stop with `make down`. Named database volumes persist across restarts. To reset local data, stop Compose and remove the named volumes explicitly. Removing `.dev/secrets` does not remove database state; never regenerate local credentials while retaining a data volume unless credentials are rotated in PostgreSQL/Redis too.

## Run checks

```sh
make test
make lint
make build
```

Dependency integration checks are opt-in and use the local Compose PostgreSQL and Redis:

```sh
docker compose up -d --wait postgres redis
RIVERGATE_INTEGRATION=1 \
RIVERGATE_ENV=test \
DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 \
DATABASE_NAME=rivergate DATABASE_USER=rivergate \
DATABASE_PASSWORD_FILE="$PWD/.dev/secrets/database_password" \
DATABASE_SSLMODE=disable \
REDIS_ADDR=127.0.0.1:6379 \
REDIS_PASSWORD_FILE="$PWD/.dev/secrets/redis_password" \
go test -tags=integration ./internal/platform/integration/...
```

The test checks connectivity only; it does not exercise rotation, security or production failure guarantees.

## Configuration

`RIVERGATE_CONFIG_FILE` optionally points to a validated JSON configuration file. Environment variables override file values. The example is [`config.example.json`](../../config.example.json). Database and Redis passwords are supplied through protected files, never inline values. In production, database TLS must use `verify-ca` or `verify-full`; disable TLS only in an explicitly isolated development/test setup.

The application does not run migrations at startup. Use `go run ./cmd/migrate` with the database settings before starting the API or worker outside Compose.
