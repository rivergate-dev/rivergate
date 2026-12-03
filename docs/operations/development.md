# Local development

Phase 1 provides the API/worker process shells, PostgreSQL and Redis connectivity, versioned SQL migration runner, health routes, and a React dashboard shell. The Phase 2 audit slice adds append-only PostgreSQL events, the fail-closed secret-read gate, and signed audit checkpoints. Identity, secret storage, the key provider, job handlers and production deployment are not implemented yet.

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

`dev-init` creates random PostgreSQL and Redis credentials under `.dev/secrets` and records only local numeric user/group IDs in `.env`. `make up` creates a separate Ed25519 audit checkpoint signing key if one does not exist. Its private key is mounted only into the worker container; its public key is stored beside it as `audit_signing_key.pub`. Secret values are never printed. `.dev/secrets` is git-ignored. The generated credentials and signing key are for this local Compose environment only. The stack binds its published ports to loopback. Back up the signing private key and public verification key separately from PostgreSQL data; losing the private key prevents future signatures under that key, while losing the public key prevents independent verification of its checkpoints.

Open the dashboard at `http://127.0.0.1:5173` and the API liveness endpoint at `http://127.0.0.1:8080/health/live`. Readiness at `/health/ready` checks PostgreSQL and Redis. The migration service runs before API and worker startup. The Phase 1 worker has no job handlers; its health endpoint reports dependency readiness only.

Stop with `make down`. Named database volumes persist across restarts. To reset local data, stop Compose and remove the named volumes explicitly. Removing `.dev/secrets` does not remove database state; never regenerate local credentials while retaining a data volume unless credentials are rotated in PostgreSQL/Redis too. Do not replace an existing audit signing key casually: preserve old public keys for verification and follow the documented key rotation/recovery procedure before changing it.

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

The current integration target checks dependency connectivity. It does not exercise key rotation, external checkpoint export, WORM retention, or production database privilege separation.

## Configuration

`RIVERGATE_CONFIG_FILE` optionally points to a validated JSON configuration file. Environment variables override file values. The example is [`config.example.json`](../../config.example.json). Database and Redis passwords are supplied through protected files, never inline values. In production, database TLS must use `verify-ca` or `verify-full`; disable TLS only in an explicitly isolated development/test setup.

The application does not run migrations at startup. Use `go run ./cmd/migrate` with the database settings before starting the API or worker outside Compose. A worker requires `AUDIT_SIGNING_KEY_FILE`; configure `AUDIT_CHECKPOINT_INTERVAL` as a Go duration (default `5m`). Create a local key with `make audit-keygen` or `go run ./cmd/audit-keygen --key-file .dev/secrets/audit_signing_key`. The generator refuses to overwrite existing keys.
