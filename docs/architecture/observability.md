# Observability architecture

**Status:** Phase 0 proposal.

## Signals and boundaries

Instrument API, worker and operator client paths with OpenTelemetry APIs/SDKs. Expose Prometheus-compatible metrics and OTLP export; use structured `slog` logs. Correlation/request IDs link application logs and audit event references, but audit remains a separate durable system. The first-party dashboard is built on a Rivergate observability API and must not require Grafana, Loki or Tempo.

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

The API exposes aggregated health and performance views by service, time window and bounded module category, restricted to administrators. It does not expose raw host internals, secret values, raw audit records by default, or unfiltered log streams. Alert rules are versioned defaults that operators can tune. The UI explains missing telemetry and retention gaps rather than presenting false zeroes as healthy status.

## Health semantics

- **Liveness:** process event loop is progressing; avoids checking every dependency so a DB outage does not restart all replicas.
- **Readiness:** this instance can safely serve the operations routed to it; reports dependency degradation and can remove API/worker from relevant traffic.
- **Startup:** config, required migrations and key provider wiring initialized within a bounded startup window.

Health endpoints expose only component state and safe reason codes. Protect detailed diagnostics from unauthenticated access. Audit and telemetry exporter failures have separate policies; inability to persist required audit events blocks sensitive operations.

## Alerts and operations

Alert on sustained API error/latency, database saturation, Redis outage/eviction, queue age and pending growth, worker lease churn, rotation failures/overdue work, KMS errors/throttling, audit persistence/integrity errors, disk saturation and backup/restore status. Alert payloads include request/job IDs and sanitized resource references only. Dashboard, metrics and external exporters are optional views; no external observability service is a required application dependency.
