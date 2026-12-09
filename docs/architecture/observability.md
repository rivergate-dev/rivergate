# OSIRIS organization observability

**Status:** Organization-scoped dashboards, API authorization, tenant-filtered event queries, request measurements, certificate health and a 90-day request-history retention worker are implemented. Platform-wide operations and encrypted recovery remain separate system-administrator capabilities.

OSIRIS is Rivergate's observability module. It observes Rivergate's API, worker, ANUBIS and HORUS services; it does not monitor customer workloads or collect customer application telemetry. ANUBIS's append-only audit chain remains the durable record of security-sensitive operations.

## Organization boundary

One OSIRIS service can serve every organization. The authenticated dashboard selects an organization, and the API then checks the principal's `observability.read` action at that organization's scope. The browser's organization ID is only a resource selector: the server authorizes it before creating the trusted organization context used by OSIRIS queries.

ANUBIS and HORUS mark an organization request for OSIRIS only after authenticating the caller. The API records successful product-route timing into `osiris_request_events`, including the authorized organization, bounded route template, module, status class, duration and trace ID. The API never accepts telemetry event posts from a browser. The OSIRIS overview and event queries all filter by that authorized organization ID. Request projections expire after 90 days; the durable ANUBIS audit history is not pruned by this job.

```text
Authenticated principal
        |
        v
Organization selector + server-side observability.read authorization
        |
        +--> ANUBIS / HORUS authorized operation
        |         |
        |         +--> tenant-scoped audit event
        |         +--> bounded request timing and trace reference
        v
OSIRIS queries constrained by the trusted organization context
        |
        v
That organization's dashboard, alerts and history
```

Do not add an organization ID to SQL based only on a browser-provided value. Every new tenant data source must apply organization scoping in ingestion and again in the query. Shared PostgreSQL, Redis, API and worker status is explicitly presented as deployment-wide health; it contains no other organization's usage or identifiers. Dedicated deployments or storage can be added later for higher-isolation customers.

## Organization dashboard

The organization OSIRIS API is `GET /api/v1/organizations/{organization}/osiris/overview`. Owner, admin, auditor and operator policy roles have `observability.read`; machine identities and other roles do not receive it by default. The response includes:

- ANUBIS secret, KMS/encryption and dynamic credential operation counts and failures over 24 hours.
- HORUS issuance, renewal, revocation, CA, ACME and DNS provider outcomes; CA health by type/status; and certificate expiry buckets for 90 days.
- ANUBIS and HORUS request throughput, mean latency, p95 latency and a 30-day request trend.
- Recent audit history and successful request route/latency/trace references for this organization.
- Current alerts for module failures, certificates expiring within 30 days and unavailable shared dependencies.
- Shared API, worker, PostgreSQL and Redis status, clearly labeled as Rivergate deployment health.

The event view intentionally omits actor and resource IDs. It does not include request bodies, secret names or values, passwords, private keys, dynamic credentials, API tokens, database errors or SQL text. The same rule applies to metrics and traces.

## Logs, metrics and traces

The private Prometheus listener and OTLP/HTTP export remain deployment-wide interfaces for service operators. Successful authorized organization operations add `organization.id` to their trace span and create a bounded tenant request projection. Metrics retain bounded route, method, status, dependency and fixed worker-job labels; they do not add per-organization metric labels. Rivergate does not provide a native arbitrary log search or trace backend. To expose OTLP logs or traces to organization users, deploy a collector and backend that enforce organization-scoped query authorization. Never share a multi-tenant collector query credential with the browser.

Prometheus alert examples are in `../../../rivergate-deployment/deployments/observability`. Prometheus evaluates those rules; notification delivery still requires a separately configured Alertmanager. The native OSIRIS alerts are derived from current organization data and are not acknowledged incidents or a notification system. Audit history provides the durable event history for ANUBIS and HORUS operations.

## Platform operations and recovery

The system-admin-only `/api/v1/system/observability` view reports deployment-wide process counters, pool snapshots and worker health. It is not an organization OSIRIS dashboard. Encrypted database/configuration backup, verification and isolated restore workflows are platform recovery features, not the default meaning of OSIRIS; see [disaster recovery](disaster-recovery.md) and [platform recovery operations](../operations/platform-recovery.md).

Worker health is exposed only on the internal worker health listener and contains fixed aggregate job counters. The API protects system-wide operational detail with explicit system-administrator authorization.
