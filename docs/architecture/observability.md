# Observability architecture

**Status:** Phase 8 in progress. The first implementation increment provides API/worker Prometheus metrics, optional OTLP HTTP metrics and traces, structured log trace correlation for sampled API requests, dependency health measurements, worker background failure counters, and a system-admin-only THOTH live health view. Broader dependency/job instrumentation, alert delivery and telemetry history remain open.

## Signals and boundaries

API and worker processes expose Prometheus metrics on separate configurable listeners (`METRICS_ADDR` defaults to loopback port 9464; `WORKER_METRICS_ADDR` defaults to loopback port 9465). When an OTLP endpoint is configured, both processes export OpenTelemetry HTTP metrics and sampled traces using OTLP/HTTP. Rivergate keeps structured `slog` logs on stdout; request-scoped logs include trace and span IDs when their request has a sampled trace. Log collectors can ingest stdout without changing the application. Audit remains a separate durable system. THOTH's first health view is native and does not require Grafana, Loki or Tempo.

The API samples 10% of requests as independent root traces. It does not accept caller-provided sampling decisions or yet propagate trace context across outbound service calls. This prevents an untrusted caller from forcing every request to be sampled; distributed trace propagation can be added when Rivergate defines trusted proxy and service boundaries.

Telemetry is operational and may be sampled/retained differently from audit. It must never contain plaintext secret values, passwords, private keys, tokens, decrypted provider configs, secret request/response bodies or unbounded secret paths. Use low-cardinality labels; no organization/secret IDs as metric labels. If identifiers are needed in traces, classify and redact them and restrict access.

## Instrumentation

- API and worker HTTP request counts, latency histograms, active requests, response class and route template. Route labels are chi templates, never concrete paths.
- Authentication and authorization outcomes using bounded reason classes, not credentials or arbitrary paths.
- Secret encrypt/decrypt duration and success/failure class; no sizes or names unless explicitly privacy-reviewed.
- PostgreSQL and Redis availability from live readiness checks. Pool-level and command-level timings are planned follow-up instrumentation.
- Worker background-job failure counters use fixed job kinds. Success duration, queue lag, attempts and lease age are planned follow-up instrumentation.
- Rotation success/failure/duration/age, key rewrap progress, provider throttles and recovery state.
- Operator reconciliation counts, duration, errors, rate-limit backoff and version skew; never secret values.
- Process CPU, memory, goroutines, GC, uptime and readiness.

Avoid high-cardinality dimensions. Use route templates, job-kind enums, provider enums and sanitized status classes. Traces omit HTTP bodies and redact sensitive headers (`Authorization`, cookies, API keys). Structured logs use allowlisted fields and centralized redaction.

## Native observability product surface

The current THOTH view is available to system administrators and reports live API, worker, PostgreSQL and Redis status plus API process-lifetime request totals, 5xx count and average latency. It labels the process reset boundary and polls current data; it does not imply historical retention or show synthetic values. Alert cards report only current failed/unconfigured health checks. Notification delivery and historical dashboards are not implemented. Prometheus scraping and OTLP export remain separate interfaces for supported collectors.

## Health semantics

- **Liveness:** current endpoint reports process liveness.
- **Readiness:** API and worker endpoints check PostgreSQL and Redis availability and update bounded dependency-up metrics.
- **Startup:** no separate startup probe is implemented; deployments rely on readiness and service startup behavior.

Health endpoints expose only component state and safe reason codes. Protect detailed diagnostics from unauthenticated access. Audit and telemetry exporter failures have separate policies; inability to persist required audit events blocks sensitive operations.

An OTLP exporter setup or delivery failure is logged with a generic message and never blocks API requests, worker jobs or audit-gated secret operations. The dashboard's OTLP field indicates exporter configuration, not collector reachability.

## Alerts and operations

The THOTH page reports current API, PostgreSQL, Redis and configured worker readiness failures. It does not deliver notifications. Later alert rules should cover sustained API errors/latency, database saturation, Redis outage, queue age, worker lease churn, rotation failures, audit persistence/integrity errors, disk saturation and backup/restore status as the corresponding telemetry becomes available. Alert payloads include request/job IDs and sanitized resource references only. OTLP export is optional; the Prometheus listener is available without an external service.
