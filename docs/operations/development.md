# Local development

Phase 1 provides the API/worker process shells, PostgreSQL and Redis connectivity, versioned SQL migration runner, health routes, and dashboard foundation. Phase 2's crypto, audit, key hierarchy, sessions, tenant authorization, local password bootstrap, encrypted administrator-configured OIDC and bounded recovery are implemented; the revised authentication paths still need manual exercise and independent review. Phase 3's organization/project/environment lifecycle, scoped policies and encrypted secret versions were reported passing tests, lint, build and Compose checks. Phase 4 adds the OpenAPI contract, user-bound API token flow, Go SDK, CLI and [developer guide](../api/developer-guide.md). Manual verification remains pending. Phase 5 adds the API-backed dashboard and platform administration; developer-reported checks passed, while manual workflow review remains open. The developer reported Phase 6 automated checks passing on 2026-12-04; manual root/org rotation, static-secret scheduling, PostgreSQL target, worker-restart and recovery exercises remain open. See the [Phase 5 dashboard smoke guide](phase-5-dashboard-smoke.md), [Phase 6 project-key rotation guide](phase-6-project-key-rotation.md), [PostgreSQL dynamic credential provider guide](postgres-dynamic-credential-provider.md), and [key hierarchy rotation guide](key-hierarchy-rotation.md).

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

`dev-init` creates random PostgreSQL and Redis credentials under `.dev/secrets`. For local development, `make up` creates a versioned AES-256 root key in `.dev/secrets/root-keys` and a separate Ed25519 audit checkpoint signing key if they do not exist. The root-key directory is mounted read-only into API and worker containers; the audit private key is mounted only into the worker. Secret and key values are never printed. `.dev/secrets` is git-ignored. These generated files are for local Compose only. The stack binds published ports to loopback. Back up root-key versions and audit signing keys separately from PostgreSQL data. A missing or mismatched root key prevents key unwrap; losing the signer private key prevents future signatures under that key, while losing its public key prevents independent checkpoint verification.

Open the dashboard at `http://127.0.0.1:5173` and the API liveness endpoint at `http://127.0.0.1:8080/health/live`. Readiness at `/health/ready` checks PostgreSQL and Redis. The migration service runs before API and worker startup. The worker runs signed audit checkpoints and polls PostgreSQL for project/root/organization key rotation, dynamic lease expiry/revocation, and due static-secret replacement requests; its health endpoint reports dependency readiness.

Stop with `make down`. Named database volumes persist across restarts. To reset local data, stop Compose and remove the named volumes explicitly. Removing `.dev/secrets` does not remove database state; never regenerate local credentials or root keys while retaining a data volume unless credentials are rotated and encrypted key records have been recovered/rewrapped. Do not replace an existing audit signing key casually: preserve old public keys for verification and follow the documented key rotation/recovery procedure before changing it.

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
go test -count=1 -p 1 -tags=integration ./internal/platform/integration/... ./internal/identity/...
```

The integration target checks PostgreSQL and Redis connectivity, audit append/hash-chain verification, append-only triggers, signed checkpoint creation, organization/project key wrapping and unwrap, project-key DEK rewrap, and workload identity storage. The updated integration suite now includes organization key rotation; root rotation, scheduled static-secret workflow, worker restart recovery, external checkpoint export, WORM retention, and production database privilege separation still need explicit verification.

Phase 2 identity integration coverage exercises synthetic OIDC identity/session persistence, organization ownership, role assignment, default-deny secret-value decisions, and audit-chain verification. It does not contact an identity provider. The legacy bootstrap-claim behavior has been retired; the replacement local bootstrap and Keycloak flow need dedicated tests and a disposable operational smoke before sign-off.

Phase 8's first increment exports low-cardinality API/worker HTTP metrics at the private `METRICS_ADDR` listener (default `127.0.0.1:9464`). The API and worker Compose containers bind this to their internal network only. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to an OTLP/HTTP collector endpoint to enable sampled traces and metric export; without it, Prometheus scraping still works. The system-admin-only THOTH view reports current API, worker, PostgreSQL and Redis health plus process-lifetime API request measurements. See the [Phase 8 observability guide](phase-8-observability.md).

## Configuration

`RIVERGATE_CONFIG_FILE` optionally points to a validated JSON configuration file. Environment variables override file values. The example is [`config.example.json`](../../config.example.json). Database and Redis passwords are supplied through protected files, never inline values. In production, database TLS must use `verify-ca` or `verify-full`; disable TLS only in an explicitly isolated development/test setup.

The application does not run migrations at startup. Use `go run ./cmd/migrate` with the database settings before starting the API or worker outside Compose. API and worker require `ROOT_KEY_DIR`; initialize a local ring with `make root-keygen` or `go run ./cmd/root-keygen --key-dir .dev/secrets/root-keys --version 1 --activate`. The generator refuses to overwrite key versions. A worker also requires `AUDIT_SIGNING_KEY_FILE`; configure `AUDIT_CHECKPOINT_INTERVAL` as a Go duration (default `5m`). Create a local signing key with `make audit-keygen` or `go run ./cmd/audit-keygen --key-file .dev/secrets/audit_signing_key`.

### Authentication setup status

The intended setup is: create the initial local administrator and one-time initial password; force a password change; configure Keycloak from Rivergate; verify an OIDC identity receives system-admin access; then disable normal local password login. OIDC is the normal sign-in path. Local recovery requires explicit out-of-band activation and expires automatically; an OIDC outage does not enable it. Rivergate explicitly maps each exact `(issuer, subject)` identity to organizations and roles. See [ADR-0008](../decisions/0008-human-authentication.md), the [product roadmap](../product-roadmap.md) and the [local Keycloak preparation guide](local-oidc.md).

The bootstrap and recovery commands are `make bootstrap-admin`, `make recovery-activate` and `make recovery-deactivate`. Recovery defaults to 15 minutes and cannot exceed one hour. OIDC provider configuration and identity grants use the HTTP API documented in [OpenAPI](../../api/openapi.yaml); they are no longer startup settings. See the [manual bootstrap and Keycloak smoke guide](local-oidc.md). Test results and independent review are pending.
