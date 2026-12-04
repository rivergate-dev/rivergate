# Local development

Phase 1 provides the API/worker process shells, PostgreSQL and Redis connectivity, versioned SQL migration runner, health routes, and a React dashboard shell. Phase 2 adds audit integrity, AES-256-GCM envelope primitives, a versioned local root-key provider, wrapped organization/project key metadata, OIDC human authentication, one-time bootstrap, hashed sessions, CSRF validation, tenant membership and default-deny authorization; the developer reported its unit/integration tests, lint, build and Compose validation passed. Phase 3 adds organization/project/environment lifecycle, scoped policies and encrypted secret versions; its test, lint, build and Compose checks were reported passing. Phase 4 adds the OpenAPI contract, user-bound API token flow, Go SDK, CLI and [developer guide](../api/developer-guide.md). Phase 4 manual verification remains pending. Dashboard workflows, key and secret rotation, dynamic credentials, and production deployment are later milestones.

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

`dev-init` creates random PostgreSQL, Redis and unused OIDC placeholder values under `.dev/secrets` and records local IDs plus empty OIDC settings in `.env`. For local development, `make up` creates a versioned AES-256 root key in `.dev/secrets/root-keys` and a separate Ed25519 audit checkpoint signing key if they do not exist. The root-key directory is mounted read-only into API and worker containers; the audit private key is mounted only into the worker; the OIDC client-secret file is mounted into the API only. Secret and key values are never printed. `.dev/secrets` is git-ignored. These generated files are for local Compose only. The stack binds published ports to loopback. Back up root-key versions and audit signing keys separately from PostgreSQL data. A missing or mismatched root key prevents key unwrap; losing the signer private key prevents future signatures under that key, while losing its public key prevents independent checkpoint verification.

Open the dashboard at `http://127.0.0.1:5173` and the API liveness endpoint at `http://127.0.0.1:8080/health/live`. Readiness at `/health/ready` checks PostgreSQL and Redis. The migration service runs before API and worker startup. The Phase 1 worker has no job handlers; its health endpoint reports dependency readiness only.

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
go test -tags=integration ./internal/platform/integration/...
```

The integration target checks PostgreSQL and Redis connectivity, audit append/hash-chain verification, append-only triggers, signed checkpoint creation, and organization/project key wrapping and unwrap. It does not exercise key rotation, external checkpoint export, WORM retention, or production database privilege separation.

Phase 2 identity integration coverage exercises synthetic OIDC identity/session persistence, organization ownership, role assignment, default-deny secret-value decisions, and audit-chain verification. It does not contact an identity provider and deliberately does not consume the installation-wide bootstrap credential. Exercise bootstrap claim/replay on a disposable database before operational use.

## Configuration

`RIVERGATE_CONFIG_FILE` optionally points to a validated JSON configuration file. Environment variables override file values. The example is [`config.example.json`](../../config.example.json). Database and Redis passwords are supplied through protected files, never inline values. In production, database TLS must use `verify-ca` or `verify-full`; disable TLS only in an explicitly isolated development/test setup.

The application does not run migrations at startup. Use `go run ./cmd/migrate` with the database settings before starting the API or worker outside Compose. API and worker require `ROOT_KEY_DIR`; initialize a local ring with `make root-keygen` or `go run ./cmd/root-keygen --key-dir .dev/secrets/root-keys --version 1 --activate`. The generator refuses to overwrite key versions. A worker also requires `AUDIT_SIGNING_KEY_FILE`; configure `AUDIT_CHECKPOINT_INTERVAL` as a Go duration (default `5m`). Create a local signing key with `make audit-keygen` or `go run ./cmd/audit-keygen --key-file .dev/secrets/audit_signing_key`.

### Configure OIDC and issue the initial administrator

For local OIDC, set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `OIDC_REDIRECT_URL` in `.env`; the redirect must exactly match the provider registration and usually is `http://127.0.0.1:8080/auth/oidc/callback`. Always start sign-in at `http://127.0.0.1:8080/auth/oidc/login` so the browser host matches that callback. Set `OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret`. Replace `.dev/secrets/oidc_client_secret` with the provider-issued client secret and keep its restrictive permissions. `DASHBOARD_URL` defaults to `http://127.0.0.1:5173` locally and must be an HTTPS origin in production. Then recreate the API container with `docker compose up -d --force-recreate api`.

After Compose has applied migrations, run `make bootstrap-admin`. It writes a short-lived single-use token to `.dev/secrets/bootstrap_admin_token` with owner-only mode and stores only its SHA-256 digest in PostgreSQL. The command does not print the token. Sign in by opening `http://127.0.0.1:8080/auth/oidc/login`; the callback sets an opaque session cookie and a readable CSRF cookie, then redirects to the dashboard. A browser client must send the CSRF cookie value in `X-CSRF-Token` when posting `{"token":"…"}` to `/auth/bootstrap/claim`. The token can be claimed once by an OIDC-authenticated identity. A consumed bootstrap cannot be reissued by the command. A new explicit issuance is allowed only after an unclaimed credential has expired.

The CLI reads database settings from `config.example.json` by default through the Make target. If the Compose database port or credentials were customized, export the matching database settings before running `make bootstrap-admin`. OIDC login is disabled unless issuer, client ID, client-secret file and redirect URL are all configured.
