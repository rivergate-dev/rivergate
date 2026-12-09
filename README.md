# Rivergate

[Rivergate](https://rivergate.dev) is an open-source security platform. ANUBIS provides Secrets Management & KMS, HORUS provides PKI & Certificate Management, and OSIRIS provides organization-scoped observability for Rivergate services. Platform backup and recovery are separate operator capabilities. See the [product roadmap](docs/product-roadmap.md) for current scope and phase status.

## Repository layout

- `cmd/api`, `cmd/worker`, `cmd/migrate`, `cmd/platform-restore`, and key/identity provisioning commands: Go services and operational tools.
- `api/openapi.yaml`: canonical OpenAPI contract served by the API.
- `internal/platform/`: shared auth, tenancy, authorization, audit, database, cache, migrations, HTTP and logging foundations.
- `internal/anubis/`: ANUBIS secrets, encryption, KMS/key providers and dynamic credential packages.
- `internal/osiris/`: OSIRIS observability and tenant-aware operational measurements.
- `internal/platform/recovery/`: system-administrator backup and restore workflows.
- `internal/horus/`: CA policy, issuance, inventory, renewal, revocation, CRL/OCSP, ACME and DNS-01 lifecycle; CA key operations are delegated to ANUBIS signing.
- `internal/platform/migrations/sql`: ordered, embedded PostgreSQL migrations.
- `dashboard/`: Rivergate's authenticated product dashboard (React, TypeScript and Vite). It is part of this application repo and is not the public rivergate.dev website.
- `docs/architecture`, `docs/decisions`: system design and accepted ADRs.
- `docs/product-roadmap.md`: ANUBIS, HORUS and OSIRIS scope, phase status and roadmap boundaries.
- `docs/operations`: application, security, and feature-specific operational guidance.

HORUS's first implementation and current limits are documented in the [PKI operations guide](docs/operations/horus-pki.md), [dashboard guide](docs/operations/horus-dashboard.md) and [ADR-0015](docs/decisions/0015-horus-pki.md). It uses ANUBIS-protected P-256 signing operations, supports Let's Encrypt through Cloudflare DNS-01, imports external CA public certificates, and automates Kubernetes TLS Secret renewal through the sibling Operator. The dashboard manages CA inventory, issue/renew/revoke workflows, ACME and DNS provider setup. External CA signing protocols, hardware key providers and DNS providers beyond Cloudflare are not implemented.

The project modules are split into sibling repositories: [`rivergate-cli`](../rivergate-cli), [`rivergate-sdk-go`](../rivergate-sdk-go), [`rivergate-operator`](../rivergate-operator), [`rivergate-helm`](../rivergate-helm), and [`rivergate-deployment`](../rivergate-deployment). [`rivergate-website`](../rivergate-website) is reserved for the public rivergate.dev site. The CLI and Operator use the sibling SDK checkout through local module replacements.

## Local development

```sh
make -C ../rivergate-deployment up
```

The deployment `up` target creates local credentials and keys on a fresh workspace. See [local development](../rivergate-deployment/docs/operations/development.md) for prerequisites, configuration, migrations and cleanup.

## Phase 1 status: complete

Implemented and runtime-verified foundation: Go module and process layout, validated JSON/environment configuration, PostgreSQL and Redis clients, checksummed SQL migration runner, structured logging, sanitized error handling, liveness/readiness endpoints, React dashboard shell, Docker Compose development environment, CI checks and unit/integration test scaffolding. PostgreSQL/Redis integration tests passed, and the API, worker, PostgreSQL, Redis and dashboard containers reported healthy in the local Compose run.

## Phase 2 status: core implementation present; sign-off incomplete

Implemented foundations include AES-256-GCM envelopes and canonical AAD, versioned local root-key custody, wrapped organization/project key hierarchy, local password bootstrap and forced password change, encrypted administrator-managed OIDC configuration, explicit identity grants, tenant memberships and default-deny authorization, and append-only hash-chained audit records with signed checkpoints. Out-of-band recovery defaults to 15 minutes and has a one-hour hard maximum. Manual verification, independent security review, findings and evidence remain outstanding; Phase 2 sign-off is not recorded.

Phase 2 does not implement external checkpoint export/WORM integration, recovery alert delivery, or production deployment guarantees. ANUBIS includes customer-managed project KMS keys with encrypt/decrypt, data-key generation and unwrap, version rotation, disablement, destruction and audited REST/CLI/Go SDK operations. These project keys use Rivergate's internal project-key hierarchy; the separate root wrapping provider supports local custody and native AWS KMS, Google Cloud KMS and Azure Key Vault adapters. Phase 6 also contains project/root/organization key rewrap workflows and a durable static-secret replacement schedule. Manual rotation and recovery exercises remain open. Static schedules create requests and do not mutate external credentials. Local login is disabled after OIDC-admin verification and available only through explicit out-of-band activation.

## Phase 3 status: complete

The API supports organization, project, environment and secret lifecycle operations; scoped access policies; immutable encrypted versions; metadata-only listing; historical retrieval; rollback-as-new-version; soft deletion; tenant-scoped SQL; and fail-closed audited value reads. The developer reported passing unit/integration tests, lint, build and Compose validation. See the [secrets API contract](docs/architecture/secrets-api.md). The dashboard is Phase 5, and rotation and dynamic credentials are Phase 6. Retention enforcement and purge workflows remain later work.

## Phase 4 status: implementation present; manual verification pending

Phase 4 includes the served OpenAPI 3.1 contract, expiring personal API token lifecycle, bearer authentication for public API routes, a Go SDK and a Go CLI, plus local bootstrap, Keycloak OIDC configuration and identity mapping endpoints. Tokens are principal-bound and inherit current Rivergate policies. See the [API, SDK and CLI developer guide](docs/api/developer-guide.md) and [ADR-0009](docs/decisions/0009-personal-api-tokens.md). The CLI is maintained in the sibling `rivergate-cli` and `rivergate-sdk-go` repos. Manual verification is pending.

## Phase 5 status: developer-reported checks passed; manual workflow review pending

The dashboard provides local bootstrap sign-in and forced password change, configured OIDC sign-in, organization and project/environment administration, secret metadata and version workflows, explicit secret reveal, membership and policy administration, key metadata, audit events, and live dependency health. Platform administrators configure OIDC and manage identity status and system-admin grants. Bounded recovery remains available only through the `recovery-admin` CLI. The developer reported passing unit/integration tests, lint, build and Compose validation on 2026-12-04; browser workflow review remains open. See the [Phase 5 dashboard smoke guide](docs/operations/phase-5-dashboard-smoke.md). Phase 2 security review and bootstrap/OIDC sign-off gates remain open.

## Phase 6 status: in progress

Project-key rotation activates a new project key and rewraps historical secret DEKs through resumable PostgreSQL batches. Dynamic credential providers support PostgreSQL and Redis, with organization-KEK-wrapped target configuration, exact operator-approved targets, bounded leases, renewal/revocation, worker expiry, retries, idempotency and audit-gated one-time password responses. Root and organization key rotation, customer-managed project KMS keys and static-secret replacement schedules are implemented; disposable root rotation, full schedule workflow, target/recovery, and worker-restart exercises remain pending. Static schedules create durable requests but do not change external credentials. See [ADR-0010](docs/decisions/0010-project-key-rotation-jobs.md), [ADR-0011](docs/decisions/0011-postgresql-dynamic-credential-leases.md), [ADR-0012](docs/decisions/0012-hierarchical-key-rotation.md), [ADR-0013](docs/decisions/0013-static-secret-rotation-schedules.md), the [PostgreSQL provider guide](docs/operations/postgres-dynamic-credential-provider.md), [Redis provider guide](docs/operations/redis-dynamic-credential-provider.md), and the [key rotation guide](docs/operations/key-hierarchy-rotation.md). DEK compromise re-encryption remains future work.

## Phase 7 status: implementation present; live workload smoke pending

The Operator is maintained in the sibling `rivergate-operator` repo and its chart in `rivergate-helm`. It uses controller-runtime, Kubebuilder API markers and versioned CRDs for `RivergateStore` and `RivergateSecret`, with reconciliation and namespaced RBAC packaged in the chart. Automated controller tests, envtest, workload database integration, Kind RBAC checks and chart rollout were developer-reported passing. A live Kind token-exchange/secret-delivery, source-update/revocation, and upgrade/recovery exercise remains open. See the [Operator guide](../rivergate-operator/README.md) and [architecture](../rivergate-operator/docs/architecture.md).

## Phase 8 status: automated checks reported passing; local smoke pending

OSIRIS includes organization-authorized ANUBIS/HORUS operation history, API latency and usage trends, CA/expiry health, current alerts and shared Rivergate service status. Prometheus and OTLP remain deployment interfaces; the native dashboard uses organization-filtered PostgreSQL queries. Platform administrators separately manage encrypted PostgreSQL backups and restore exercises with `rivergate-platform-restore`. Root and audit signing keys remain under independent operator custody; encrypted-file replication and alert notification are deployment integrations. See the [OSIRIS verification guide](../rivergate-deployment/docs/operations/phase-8-observability.md) and [platform recovery operations](docs/operations/platform-recovery.md).

**Authentication flow:** `make bootstrap-admin` creates the initial local administrator and writes its one-time password to an owner-only file. Change the password at first login, configure Keycloak through the authenticated API, and explicitly grant system-admin access to a verified OIDC identity. After handoff, local password login is disabled except during out-of-band recovery (15-minute default, one-hour maximum). See [ADR-0008](docs/decisions/0008-human-authentication.md) and the [developer guide](docs/api/developer-guide.md).

For a disposable local OIDC provider, use the [Keycloak testing runbook](docs/operations/local-oidc.md).

Security decisions are recorded in the [ADR register](docs/decisions/README.md). Root key material is never stored in PostgreSQL or Redis. Independent review and the OIDC/bootstrap smoke exercise remain required before broader rollout.

See the [Phase 2 security foundation closeout](docs/architecture/phase-2-security-foundation.md) for implemented scope, limits and exit evidence.
