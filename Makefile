.PHONY: help root-keygen root-key-rotate audit-keygen bootstrap-admin recovery-activate recovery-deactivate migrate tidy test test-go test-frontend test-integration lint build clean

GOCACHE ?= $(CURDIR)/.cache/go-build
OPERATOR_ID ?= local-operator
INTEGRATION_DATABASE_PORT ?= 5432
INTEGRATION_REDIS_PORT ?= 6379
export GOCACHE

help:
	@printf '%s\n' \
	  'make root-keygen       Generate a local root key version' \
	  'make root-key-rotate   Start audited rewrapping after activating a new root version' \
	  'make audit-keygen      Generate the local audit checkpoint signing key' \
	  'make bootstrap-admin   Create the one-time local bootstrap administrator' \
	  'make recovery-activate Activate bounded operator recovery (default 15m, max 1h)' \
	  'make recovery-deactivate Disable active operator recovery' \
	  'make migrate           Run SQL migrations against the configured database' \
	  'make tidy              Tidy the Rivergate Go module' \
	  'make test              Run core Go and dashboard unit tests' \
	  'make test-integration  Run PostgreSQL, Redis, identity, workload, key and audit integration tests' \
	  '  INTEGRATION_DATABASE_PORT / INTEGRATION_REDIS_PORT select the local test ports' \
	  'make lint              Run Go vet and frontend lint' \
	  'make build             Build Go services and dashboard'

root-keygen:
	go run ./cmd/root-keygen --key-dir ../rivergate-deployment/.dev/secrets/root-keys --version 1 --activate

root-key-rotate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/root-key-rotate --key-dir ../rivergate-deployment/.dev/secrets/root-keys --operator $(OPERATOR_ID)

audit-keygen:
	go run ./cmd/audit-keygen --key-file ../rivergate-deployment/.dev/secrets/audit_signing_key

bootstrap-admin:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/bootstrap-admin --output ../rivergate-deployment/.dev/secrets/bootstrap-admin-credentials

recovery-activate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/recovery-admin activate

recovery-deactivate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/recovery-admin deactivate

migrate:
	go run ./cmd/migrate

tidy:
	go mod tidy

test: test-go test-frontend

test-go:
	go test ./api/... ./cmd/... ./internal/...

test-frontend:
	cd dashboard && npm test -- --run

test-integration:
	@test -f ../rivergate-deployment/.env || $(MAKE) -C ../rivergate-deployment dev-init
	POSTGRES_PORT=$(INTEGRATION_DATABASE_PORT) REDIS_PORT=$(INTEGRATION_REDIS_PORT) \
		docker compose --env-file ../rivergate-deployment/.env -f ../rivergate-deployment/compose.yaml up -d --wait postgres redis
	RIVERGATE_INTEGRATION=1 RIVERGATE_ENV=test \
	DATABASE_HOST=127.0.0.1 DATABASE_PORT=$(INTEGRATION_DATABASE_PORT) DATABASE_NAME=rivergate \
	DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/database_password \
	DATABASE_SSLMODE=disable REDIS_ADDR=127.0.0.1:$(INTEGRATION_REDIS_PORT) \
	REDIS_PASSWORD_FILE=$(CURDIR)/../rivergate-deployment/.dev/secrets/redis_password \
	go test -count=1 -p 1 -tags=integration ./internal/platform/integration/... ./internal/platform/auth/...

lint:
	go vet ./api/... ./cmd/... ./internal/...
	cd dashboard && npm run lint

build:
	go build ./cmd/api ./cmd/worker ./cmd/migrate ./cmd/platform-restore ./cmd/audit-keygen ./cmd/root-keygen ./cmd/root-key-rotate ./cmd/bootstrap-admin ./cmd/recovery-admin
	cd dashboard && npm run build

clean:
	$(MAKE) -C ../rivergate-deployment down
	rm -rf dashboard/dist dashboard/coverage
