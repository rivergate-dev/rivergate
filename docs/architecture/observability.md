# Observability architecture

**Status:** Phase 8 future design. Current implementation provides structured logs and liveness/readiness endpoints only. OpenTelemetry, metrics, traces, alerting, and THOTH dashboards are not implemented.

## Signals and boundaries

When Phase 8 starts, instrument API and worker paths with OpenTelemetry APIs/SDKs and expose Prometheus-compatible metrics and OTLP export. The current application uses structured `slog` logs and request IDs, but does not provide metrics/traces or a THOTH API. Audit remains a separate durable system. Any first-party observability dashboard must not require Grafana, Loki or Tempo.

Telemetry is operational and may be sampled/retained differently from audit. It must never contain plaintext secret values, passwords, private keys, tokens, decrypted provider configs, secret request/response bodies or unbounded secret paths. Use low-cardinality labels; no organization/secret IDs as metric labels. If identifiers are needed in traces, classify and redact them and restrict access.

## Instrumentation

- API request counts, latency histograms, response class, route template and dependency timings.
- Authentication and authorization outcomes using bounded reason classes, not credentials or arbitrary paths.
- Secret encrypt/decrypt duration and success/failure class; no sizes or names unless explicitly privacy-reviewed.
- PostgreSQL pool open/idle/wait counts, query class latency, errors and migration state.
- Redis connectivity, command latency, stream lag/pending counts and reconnects.
- Worker active jobs by bounded kind/state, queue lag, age, attempts, retries, dead-letter count and lease expiry.
- Rotation success/failure/duration/age, key rewrap progress, provider throttles and recovery state.
- Operator reconciliation counts, duration, errors, rate-limit backoff and version skew; never secret values.
- Process CPU, memory, goroutines, GC, uptime, readiness and build version.

Avoid high-cardinality dimensions. Use route templates, job-kind enums, provider enums and sanitized status classes. Traces omit HTTP bodies and redact sensitive headers (`Authorization`, cookies, API keys). Structured logs use allowlisted fields and centralized redaction.

## Native observability product surface

Future native observability APIs may expose aggregated health and performance views by service, time window and bounded module category, restricted to administrators. No metrics, traces, alert rules, or THOTH operational views are currently exposed. Future UI must explain missing telemetry and retention gaps rather than presenting false zeroes as healthy status.

## Health semantics

- **Liveness:** current endpoint reports process liveness.
- **Readiness:** current endpoint checks PostgreSQL and Redis availability.
- **Startup:** no separate startup probe is implemented; deployments rely on readiness and service startup behavior.

Health endpoints expose only component state and safe reason codes. Protect detailed diagnostics from unauthenticated access. Audit and telemetry exporter failures have separate policies; inability to persist required audit events blocks sensitive operations.

## Alerts and operations

When observability is implemented, alert on sustained API error/latency, database saturation, Redis outage, queue age, worker lease churn, rotation failures, KMS errors, audit persistence/integrity errors, disk saturation and backup/restore status as those capabilities become available. Alert payloads include request/job IDs and sanitized resource references only. No external observability service is currently required by the application.
