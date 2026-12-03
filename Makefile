.PHONY: help dev-init audit-keygen up down logs migrate test test-go test-frontend test-integration lint build clean

GOCACHE ?= $(CURDIR)/.cache/go-build
export GOCACHE

help:
	@printf '%s\n' \
	  'make dev-init          Generate local-only development credentials' \
	  'make audit-keygen      Generate the local audit checkpoint signing key' \
	  'make up                Start the Docker Compose development stack' \
	  'make down              Stop the development stack' \
	  'make migrate           Run SQL migrations against the configured database' \
	  'make test              Run Go and dashboard unit tests' \
	  'make test-integration  Run PostgreSQL and Redis integration tests' \
	  'make lint              Run Go vet and frontend lint' \
	  'make build             Build Go services and the dashboard'

dev-init:
	@./scripts/dev-init.sh

audit-keygen:
	go run ./cmd/audit-keygen --key-file .dev/secrets/audit_signing_key

up:
	@test -f .env || $(MAKE) dev-init
	@test -f .dev/secrets/audit_signing_key || $(MAKE) audit-keygen
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

migrate:
	go run ./cmd/migrate

test: test-go test-frontend

test-go:
	go test ./cmd/... ./internal/...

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
	go test -tags=integration ./internal/platform/integration/...

lint:
	go vet ./cmd/... ./internal/...
	cd dashboard && npm run lint

build:
	go build ./cmd/server ./cmd/worker ./cmd/migrate ./cmd/audit-keygen
	cd dashboard && npm run build

clean:
	docker compose down
	rm -rf dashboard/dist dashboard/coverage
