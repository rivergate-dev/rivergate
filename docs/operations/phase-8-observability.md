# Phase 8: THOTH observability

**Status:** First implementation increment is in place. Run the checks and local smoke below before treating this increment as verified.

## What this increment provides

- API and worker HTTP request counters, latency histograms and active request gauges, grouped by bounded method, route template and response class.
- Go runtime and process metrics, PostgreSQL/Redis readiness gauges, and fixed-kind worker background failure counters.
- Optional OpenTelemetry HTTP metrics and sampled traces over OTLP/HTTP.
- Structured logs remain on stdout. Sampled API request logs carry trace and span IDs; no log exporter is bundled.
- A system-admin-only THOTH page with live component health and API process-lifetime counts. Counts reset when the API restarts. The page reports current health failures; it does not retain history or deliver notifications.

Audit stays in PostgreSQL and remains independent of telemetry. No values, request bodies, passwords, tokens, key material, tenant IDs or secret identifiers are added to telemetry. HTTP metrics use route templates rather than concrete paths.

## Automated checks

Run these from the repository root after implementation work is ready for verification:

```sh
make tidy
make test
make test-integration
make lint
make build
docker compose config --quiet
```

## Local Compose smoke

Start the local stack and confirm its health endpoints:

```sh
make up
curl -fsS http://127.0.0.1:8080/health/live
curl -fsS http://127.0.0.1:8080/health/ready
docker compose ps
```

The scrape listeners are not published to the host. Inspect them inside each container:

```sh
docker compose exec api wget -qO- http://127.0.0.1:9464/metrics | grep -E 'rivergate_http_(requests_total|request_duration_seconds|active_requests)|rivergate_dependency_up'
docker compose exec worker wget -qO- http://127.0.0.1:9464/metrics | grep -E 'rivergate_http_(requests_total|request_duration_seconds|active_requests)|rivergate_worker_job_failures_total'
```

Sign in as a Rivergate system administrator, open **THOTH · Observability**, and check that API, worker, PostgreSQL and Redis show live health. Generate a few requests and confirm request totals and average latency change on the next poll. The values are process-lifetime measurements, not retained history. Stop the worker and confirm the page reports the unavailable worker; restart it and confirm health recovers. Do not print secret values while exercising ANUBIS routes.

Prometheus-compatible metrics are on `/metrics` at `METRICS_ADDR` (`127.0.0.1:9464` by default) and `WORKER_METRICS_ADDR` (`127.0.0.1:9465` by default). Rivergate Compose binds both listeners to the internal Compose network on port 9464 and publishes neither port on the host. Deployments must keep these unauthenticated scrape listeners on a private network and restrict collector access.

## OTLP/HTTP collector

Rivergate does not install a collector or backend. If a collector is already reachable from both API and worker containers, set its OTLP/HTTP base endpoint before rebuilding/restarting the stack:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 make up
```

The collector hostname above is an example; it must resolve from the Rivergate containers. Configure TLS and authentication through deployment-managed OTLP settings/secrets when required. Do not put bearer tokens or collector credentials in shell history, source control, or a broadly readable Compose environment. With no OTLP endpoint, Prometheus scraping and structured stdout logs remain available.

## Current limits

THOTH does not yet retain metric history, send alert notifications, export logs over OTLP, instrument PostgreSQL pool/Redis command timings, measure successful rotation/job duration or queue lag, or collect Operator reconciliation data. The current dashboard is a live health view plus actual API process counters; it does not replace a metrics backend. Those increments should be added only with real measurements and bounded labels.
