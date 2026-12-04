.PHONY: help dev-init root-keygen root-key-rotate audit-keygen bootstrap-admin recovery-activate recovery-deactivate up down logs migrate tidy test test-go test-operator test-operator-envtest test-frontend test-integration lint build clean

GOCACHE ?= $(CURDIR)/.cache/go-build
OPERATOR_ID ?= local-operator
export GOCACHE

help:
	@printf '%s\n' \
	  'make dev-init          Generate local-only development credentials' \
	  'make root-keygen       Generate a local root key version' \
	  'make root-key-rotate   Start audited rewrapping after activating a new root version' \
	  'make audit-keygen      Generate the local audit checkpoint signing key' \
	  'make bootstrap-admin   Create the one-time local bootstrap administrator' \
	  'make recovery-activate Activate bounded operator recovery (default 15m, max 1h)' \
	  'make recovery-deactivate Disable active operator recovery' \
	  'make up                Start the Docker Compose development stack' \
	  'make down              Stop the development stack' \
	  'make migrate           Run SQL migrations against the configured database' \
	  'make tidy              Tidy the root and Kubernetes Operator Go modules' \
	  'make test              Run Go and dashboard unit tests' \
	  'make test-operator     Run Kubernetes Operator unit tests' \
	  'make test-operator-envtest  Run Operator API-server reconciliation/failure-recovery test' \
	  'make test-integration  Run PostgreSQL, Redis, identity, workload, key and audit integration tests' \
	  'make lint              Run Go vet and frontend lint' \
	  'make build             Build Go services, CLI and dashboard'

dev-init:
	@./scripts/dev-init.sh

root-keygen:
	go run ./cmd/root-keygen --key-dir .dev/secrets/root-keys --version 1 --activate

root-key-rotate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/root-key-rotate --key-dir .dev/secrets/root-keys --operator $(OPERATOR_ID)

audit-keygen:
	go run ./cmd/audit-keygen --key-file .dev/secrets/audit_signing_key

bootstrap-admin:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/bootstrap-admin --output .dev/secrets/bootstrap-admin-credentials

recovery-activate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/recovery-admin activate

recovery-deactivate:
	RIVERGATE_ENV=development DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/.dev/secrets/database_password DATABASE_SSLMODE=disable go run ./cmd/recovery-admin deactivate

up:
	@test -f .env || $(MAKE) dev-init
	@test -f .dev/secrets/root-keys/active || $(MAKE) root-keygen
	@test -f .dev/secrets/audit_signing_key || $(MAKE) audit-keygen
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

migrate:
	go run ./cmd/migrate

tidy:
	go mod tidy
	cd operator && go mod tidy

test: test-go test-operator test-frontend

test-go:
	go test ./api/... ./cmd/... ./internal/... ./sdk/...

test-operator:
	cd operator && go test ./...

test-operator-envtest:
	@test -n "$(KUBEBUILDER_ASSETS)" || { echo 'Set KUBEBUILDER_ASSETS to the envtest control-plane binaries directory'; exit 2; }
	cd operator && KUBEBUILDER_ASSETS="$(KUBEBUILDER_ASSETS)" go test ./internal/controller -run TestReconcileWithAPIServerAndRecoverFromRivergateFailure -count=1

test-frontend:
	cd dashboard && npm test -- --run

test-integration:
	@test -f .env || $(MAKE) dev-init
	docker compose up -d --wait postgres redis
	RIVERGATE_INTEGRATION=1 RIVERGATE_ENV=test \
	DATABASE_HOST=127.0.0.1 DATABASE_PORT=5432 DATABASE_NAME=rivergate \
	DATABASE_USER=rivergate DATABASE_PASSWORD_FILE=$(CURDIR)/.dev/secrets/database_password \
	DATABASE_SSLMODE=disable REDIS_ADDR=127.0.0.1:6379 \
	REDIS_PASSWORD_FILE=$(CURDIR)/.dev/secrets/redis_password \
	go test -p 1 -tags=integration ./internal/platform/integration/... ./internal/identity/...

lint:
	go vet ./api/... ./cmd/... ./internal/... ./sdk/...
	cd operator && go vet ./...
	cd dashboard && npm run lint

build:
	go build ./cmd/server ./cmd/worker ./cmd/migrate ./cmd/audit-keygen ./cmd/root-keygen ./cmd/root-key-rotate ./cmd/bootstrap-admin ./cmd/recovery-admin
	mkdir -p bin
	go build -trimpath -o bin/rivergate ./cmd/rivergate
	cd operator && go build -trimpath -o ../bin/rivergate-operator ./cmd/rivergate-operator
	cd dashboard && npm run build

clean:
	docker compose down
	rm -rf dashboard/dist dashboard/coverage
