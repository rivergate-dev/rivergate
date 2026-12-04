# Deployment architecture

**Status:** Phase 0 proposal.

## Runtime services

- **API:** stateless Go HTTP service; horizontally scalable.
- **Worker:** Go process for scheduled/async workflows; independently scaled and permissioned.
- **Dashboard:** static React assets served by a dedicated container or ingress/CDN, configured to the public API origin.
- **PostgreSQL:** durable primary database; managed/external preferred for production.
- **Redis:** required by current API/worker configuration for health and short-lived OIDC flow state; durable queue/cache/coordination features are future work.
- **Key provider:** the current provider is explicitly provisioned local key custody. External KMS/HSM adapters are future work.

API and worker use the same released image with distinct commands where practical. Migrations run as a separate one-shot job before new replicas become ready. No node-local state is required. Graceful shutdown prevents dropped leases and incomplete requests.

## Docker Compose profiles

Provide a development/self-hosted Compose profile with API, worker, dashboard, PostgreSQL and Redis, named persistent volumes, health checks, private network, non-root containers, resource limits and a documented bootstrap process. Provide an external-dependency profile that accepts separately configured PostgreSQL and Redis endpoints and TLS. Publish an example `.env.example` containing no real credentials and fail closed when required secrets are absent. Local dev may generate disposable credentials only through an explicit dev-only command.

Production Compose guidance must require TLS termination, backup and restore, firewalling, image pinning, and regular upgrades. The initial local key provider uses a separately mounted protected root-key directory shared only with API/worker identities; it must not be mounted into PostgreSQL, Redis, dashboard, or operator containers. External KMS/HSM may be added through a validated provider adapter. Compose is not presented as HA.

## Helm/Kubernetes

Chart provides API Deployment/Service, worker Deployment, dashboard Deployment/Service, migration Job, service accounts, ingress or Gateway API routes where supported, NetworkPolicies, PDBs, probes, resource requests/limits, topology spread, pod anti-affinity options, security contexts, read-only root filesystem where compatible, and autoscaling. API and worker have separate service accounts and minimal RBAC. Do not mount encryption root key into dashboard or operator.

PostgreSQL and Redis may be external or bundled as optional dependencies. Values must make each dependency independently configurable. For production HA, external managed databases are recommended; bundled subcharts are an operational convenience, not an implicit production architecture. NetworkPolicy restricts API/worker to required endpoints. Ingress TLS and internal TLS configuration are explicit.

Use Kubernetes Secret, external-secrets mechanism, CSI driver, workload identity, or KMS integration to supply sensitive configuration. For the initial local key provider, mount versioned root-key files read-only to API and worker pods only, with restrictive permissions and deployment-managed access. If Kubernetes Secrets carry root-key files, require encryption at rest for etcd and tightly restricted read permissions; prefer an external secret/CSI mechanism where available. Do not place key material in plain Helm values, rendered ConfigMaps, image layers, or Git. Avoid chart hooks that permanently mutate data before application readiness. Upgrade docs describe CRD/schema/app ordering and rollback boundaries.

## High availability

Stateless API replicas share PostgreSQL, Redis and key-provider access. Worker consumers use distributed leases and idempotent state transitions. Configure connection pool max across all replicas and preserve headroom. PostgreSQL primary failover and Redis failover semantics must be tested for the selected service. API may temporarily return dependency errors during failover; do not acknowledge secrets/jobs whose durable state is uncertain.

Use readiness to keep unconfigured/unhealthy replicas out of service, liveness to detect stuck processes, and startup probes for migrations/config/key-provider initialization where required. Avoid readiness checks that cause cascading restarts for transient dependency outages. Termination grace period must cover request drain and job release.

## Secure configuration and bootstrap

Bootstrap is an explicit one-time operation that creates a local system administrator and writes a generated initial password to an owner-only file. The administrator must change it before performing setup work, then configures Keycloak through Rivergate and verifies that an OIDC identity receives system-admin access. No default credential ships in any deployment. Disable local password login for normal use after that verification; retain recovery capability only for explicit out-of-band activation (15-minute default, one-hour maximum), with durable audit records for activation, use and deactivation. An OIDC outage must not activate it automatically. Alert delivery is not implemented. Do not grant this account tenant secret permissions by virtue of its system-admin role. Configuration is schema-validated and reports field names without values. OIDC client secrets are encrypted through the configured key provider at rest; root key material remains outside PostgreSQL and Redis. Key recovery material is backed up independently of PostgreSQL.

## Images and release process

Use minimal distroless/non-root runtime images where practical, multi-stage reproducible builds, pinned base images, SBOM, vulnerability review, provenance and signed releases. Pin deployment images by version/digest. CI verifies chart rendering, migration compatibility, container health and upgrade/rollback procedure. Do not claim production readiness from a successful image build alone.
