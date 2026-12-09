# ADR-0018: Organization-scoped OSIRIS

- **Status:** Accepted
- **Date:** 2026-12-09
- **Supersedes:** The OSIRIS product-boundary portions of [ADR-0016](0016-osiris-observability-and-recovery.md)

## Context

OSIRIS is Rivergate's observability module. The previous dashboard treated it as a system-administrator view and grouped backup/disaster recovery under the OSIRIS product name. Organizations need their own operational view of ANUBIS and HORUS while sharing one Rivergate installation. A browser-supplied organization identifier must never be enough to read telemetry.

## Decision

1. Each organization receives an OSIRIS dashboard and a separate data boundary. One shared OSIRIS service is the default deployment model; dedicated storage/deployments may be offered as a higher-isolation option.
2. The authenticated API authorizes `observability.read` at the selected organization scope before creating trusted organization context. Tenant queries always filter by this trusted organization. The server never accepts browser-posted telemetry.
3. ANUBIS's durable audit chain remains the source for secret, KMS and dynamic credential operation outcomes. HORUS audit and certificate tables supply issuance, renewal, revocation, CA health and expiry state. A bounded `osiris_request_events` projection supplies successful API throughput, latency, route templates, trace IDs and usage trends; it expires after 90 days.
4. Telemetry excludes secret values, private keys, credentials, passwords, request bodies, actor IDs, resource IDs, SQL text and Redis keys. Prometheus metrics do not use organization labels. Successful authorized request spans may carry `organization.id`; any external collector and trace backend must enforce organization-scoped reads before exposing traces to organization users.
5. PostgreSQL, Redis, API and worker health may be shared in an organization dashboard only as deployment-wide status. It must not include another organization's usage or identifiers.
6. Native OSIRIS provides current organization alerts and operational event history. Prometheus and Alertmanager remain separate deployment integrations for metric retention and notification. Native arbitrary log search and trace query are outside the initial implementation.
7. Encrypted backups, integrity verification and restore exercises remain platform recovery operations behind system-administrator authorization. They are not the default purpose or organization-facing scope of OSIRIS.

## Consequences

The API adds an organization-scoped OSIRIS endpoint and a `observability.read` action for owner, admin, auditor and operator roles. Tenant request measurements are persisted separately from the security audit chain and pruned after 90 days; the audit chain is not pruned. Platform operators retain a separate deployment health/recovery workspace. See [OSIRIS observability](../architecture/observability.md) and [database architecture](../architecture/database.md).
