# Observability architecture

**Status:** Phase 8 implementation is in place. The developer reported automated tests, integration tests, lint, build and Compose configuration validation passing on 2026-12-04; local operational smoke remains pending. OSIRIS is the operational telemetry surface inside the Rivergate product. It is not a replacement for the durable security audit store.

OSIRIS reports operational signals about Rivergate's own API, worker and shipped modules, including ANUBIS and HORUS. It is not a general-purpose monitoring product for customer applications. OSIRIS telemetry remains separate from ANUBIS's durable access audit. Encrypted PostgreSQL backups, an authenticated recovery catalog, verification and isolated restore exercises are available when configured; see [disaster recovery](disaster-recovery.md) and [OSIRIS recovery operations](../operations/osiris-recovery.md).

## Signals and integrations

The API and worker provide three export paths:

- Prometheus-compatible `/metrics` scrape endpoints on private listeners. The default local addresses are `127.0.0.1:9464` for API and `127.0.0.1:9465` for worker. Rivergate Compose binds both containers to internal port 9464 and does not publish either metrics listener on the host.
- Optional OTLP/HTTP logs, metrics and traces for an OpenTelemetry Collector or compatible receiver. Rivergate accepts the standard shared and per-signal `OTEL_EXPORTER_OTLP_*` endpoints and headers, plus `OTEL_{LOGS,METRICS,TRACES}_EXPORTER` selectors. Remote log bodies and attributes both use allowlists.
- Structured logs on stdout for container log collectors. Sampled request logs carry trace/span correlation when a span exists. The optional OTLP log path uses a bounded attribute allowlist; raw error values and arbitrary log attributes are excluded from remote export.

Prometheus-compatible scrapers and OTLP/HTTP collectors are the supported external integration interfaces. Scrape and alert-rule examples live in `../../../rivergate-deployment/deployments/observability`. Prometheus evaluates the supplied rules; notification delivery requires separately configured Alertmanager. Backends can consume the scrape or OTLP interfaces; Rivergate does not bundle Grafana, a collector, or a third-party dashboard. The native OSIRIS page is available to system administrators and reports current health and actual process/database measurements.

The API creates 10% sampled root traces without honoring caller-supplied sampling flags or trace context. PostgreSQL and Redis operations become child spans when they run inside a sampled request. Worker database operations are independently sampled. HORUS issuance, renewal, revocation, active certificates and expiry within 30 days are reported as aggregate module signals. No request bodies, bind values, Redis keys, secret paths or credentials are added to spans.

## Measurements

- HTTP: requests, latency, active requests, method, chi route template and response class for API and worker health endpoints.
- PostgreSQL: bounded SELECT/INSERT/UPDATE/DELETE/other operation counts and durations, errors without SQL or argument values, and live pool state/acquisition counters.
- Redis: bounded command categories and durations, errors without key/value/argument data, pipeline timing, and live connection pool state, waits and timeouts.
- Worker: per-batch runs, failures, worked batches and duration for audit checkpoints, project-key rotation, key-hierarchy rotation, dynamic-credential expiry/revocation and scheduled secret replacement requests.
- Rotation state: aggregate running key-rotation jobs, pending static-secret replacement requests, pending dynamic-credential revocations and failed dynamic leases in the last 24 hours. The query returns no tenant or resource identifiers.
- HORUS: aggregate active authorities and certificates, certificates expiring within 30 days, and certificates issued, renewed or revoked in the last 24 hours. API request totals and failures are grouped by fixed route templates.
- Recovery: durable backup/verification/restore-test job and catalog state. Backup telemetry and records include encryption fingerprints and wrapped-key references, never key bytes or secret plaintext.
- Process/runtime: Go runtime and process collectors, plus uptime and API request totals since process start.
- Health: liveness and readiness for API and worker, plus current PostgreSQL/Redis availability.

Metric labels use bounded enums, status classes, route templates, dependency names and fixed worker job names. Rivergate does not attach organization, project, principal, secret, lease or provider IDs to telemetry labels. API request totals, worker job outcomes and pool counters are process-lifetime values and reset after a restart.

## Alerts and health semantics

OSIRIS currently derives active alerts from real current or process-lifetime state: unavailable dependencies/worker, unconfigured worker health, API 5xx since process start, PostgreSQL pool at 90% capacity, Redis pool wait timeouts, worker job failures since worker start, pending dynamic-credential revocations, dynamic lease failures in the last 24 hours, unavailable HORUS lifecycle state and certificates expiring within 30 days. The dashboard also warns on missing/stale backups and failed recovery jobs. Prometheus rule examples evaluate API 5xx rate, pool pressure/timeouts, worker failures and pending revocations. These are not durable incident records. Rivergate does not send notifications or retain general alert history; configure Alertmanager separately for delivery.

- **Liveness:** reports that the process responds.
- **Readiness:** checks PostgreSQL and Redis availability and updates dependency metrics.
- **Worker observability health:** an internal-network-only aggregate endpoint provides fixed job counters to the API for the system-admin dashboard. It contains no secret or tenant identifiers.
- **Metrics listeners:** unauthenticated; bind only to a private network and restrict access to approved scrapers.
- **Audit:** remains append-only PostgreSQL data with the approved hash chain and signed checkpoints. Telemetry exporters and failures do not participate in audit durability and cannot bypass ADR-0006.

OTLP setup or delivery failure is logged generically and does not block API requests, worker jobs or audit-gated secret operations. The dashboard shows whether each exporter was configured; it cannot assert collector reachability from configuration alone.

## Deliberate limits

The first complete OSIRIS increment does not provide historical storage, notification delivery, a public customer metrics API, Operator reconciliation metrics, or credential/secret-specific dimensions. Add those only with real measurements, bounded attributes and a reviewed privacy boundary.
