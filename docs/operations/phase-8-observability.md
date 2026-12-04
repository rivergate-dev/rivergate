# Phase 8: THOTH observability

**Status:** The developer reported the automated test, integration, lint, build and Compose configuration checks passing on 2026-12-04. The local Compose telemetry and dashboard checks below remain to be run before marking Phase 8 operationally verified.

## Signals provided

- API and worker HTTP request metrics and sampled OpenTelemetry spans.
- PostgreSQL query operation counts/durations and connection-pool statistics.
- Redis bounded command counts/durations and connection-pool statistics.
- Worker job outcomes and duration for key rotation, hierarchy rotation, scheduled secret replacement, lease expiry/revocation and audit checkpoint work.
- Aggregate current rotation/lease state, component health and active alert cards in the system-admin-only THOTH page.
- Structured stdout logs, with optional OTLP/HTTP log export using a safe attribute allowlist.
- Prometheus-compatible `/metrics` and optional OTLP/HTTP logs, metrics and traces.

Audit data is not exported through the telemetry path. Metrics, traces and remote logs omit secret values, credentials, SQL text and arguments, Redis keys and values, tenant/resource IDs and request bodies. The dashboard and counters show current/process-lifetime values, not historical data.

## Verification commands

Run from the repository root when ready:

```sh
make tidy
make test
make test-integration
make lint
make build
docker compose config --quiet
```

## Local Compose smoke

Start the stack and check service health:

```sh
make up
curl -fsS http://127.0.0.1:8080/health/live
curl -fsS http://127.0.0.1:8080/health/ready
docker compose ps
```

Scrape endpoints are intentionally not published on the host. Inspect the actual API and worker metrics inside the containers:

```sh
docker compose exec api wget -qO- http://127.0.0.1:9464/metrics | grep -E 'rivergate_(http_|postgres_|redis_|dependency_up|pool_|rotation_)'
docker compose exec worker wget -qO- http://127.0.0.1:9464/metrics | grep -E 'rivergate_(http_|postgres_|redis_|worker_|pool_|rotation_)'
```

Sign in as a Rivergate system administrator and open **THOTH · Observability**. Confirm the API, worker, PostgreSQL and Redis status, pool snapshots, aggregate rotation state, worker job table and exporter configuration. Generate safe API requests and confirm API counts and latency change. Verify counts reset after a process restart. Stop the worker and confirm health and worker job telemetry become unavailable; restart it and confirm they recover. Exercise a disposable key rotation and scheduled secret replacement if those workflows have been configured; confirm aggregate counts and job metrics change without exposing values.

Current alert conditions include API 5xx since API start, PostgreSQL pool at or above 90% capacity, Redis pool timeouts since process start, worker job failures since worker start, pending dynamic-credential revocations and failed dynamic leases in the last 24 hours. Use disposable local data for failure exercises.

## Prometheus-compatible scraping

Rivergate Compose exposes the API and worker metrics listeners only on the internal `rivergate` network at `api:9464` and `worker:9464`. A Prometheus service attached to that network can use these scrape targets:

```yaml
scrape_configs:
  - job_name: rivergate-api
    metrics_path: /metrics
    static_configs:
      - targets: [api:9464]
  - job_name: rivergate-worker
    metrics_path: /metrics
    static_configs:
      - targets: [worker:9464]
```

Ready-to-mount scrape and alert-rule examples are in `deployments/observability/prometheus.yml` and `deployments/observability/rivergate-alerts.yml`. The rules cover elevated API 5xx rates, PostgreSQL pool pressure, Redis pool timeouts, worker job failures and pending credential revocations. Prometheus evaluates them; configure Alertmanager separately if notifications are required.

For non-Compose deployments, set `METRICS_ADDR` and `WORKER_METRICS_ADDR` to private listener addresses and restrict them to approved collectors. The endpoints have no authentication.

## OpenTelemetry Collector export

Rivergate can export OTLP/HTTP to a collector reachable from both containers. The shared endpoint enables all three signals by default:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 make up
```

Alternatively, configure per-signal endpoints and selectors with `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` and `OTEL_LOGS_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_TRACES_EXPORTER`. Compose forwards the standard common and per-signal endpoint/header variables. Use deployment-managed secrets and TLS for authenticated production collectors; do not put collector credentials in shell history, source control or broadly readable Compose configuration.

When no collector is configured, Prometheus scraping and structured stdout logs remain available. Exporter setup or delivery failures do not block Rivergate service operations. THOTH reports exporter configuration, not remote collector health.

## Supported interfaces and limits

Supported integrations are Prometheus-compatible scraping, OTLP/HTTP Collector export, and structured stdout log collection. Rivergate does not bundle an external backend, a Grafana dashboard, durable metric history or notification delivery. Operator reconciliation telemetry and customer-specific telemetry are outside this increment.
