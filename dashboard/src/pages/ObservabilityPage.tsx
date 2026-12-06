import { useQuery } from "@tanstack/react-query";
import { APIError, request } from "../lib/api";
import { Alert, Card, CardHeader, Meter, PageHeader, Stat, StatusPill, type Tone } from "../components/ui";

type ComponentStatus = { name: string; status: "ready" | "unavailable" | "not_configured" };
type TelemetryOverview = {
  sampled_at: string;
  api: {
    service: string;
    started_at: string;
    uptime_seconds: number;
    requests_since_start: number;
    server_errors_since_start: number;
    average_request_seconds: number;
    otlp_export_configured: boolean;
    otlp_logs_configured: boolean;
    otlp_metrics_configured: boolean;
    otlp_traces_configured: boolean;
    prometheus_scrape_configured: boolean;
  };
  components: ComponentStatus[];
  pools: {
    postgres: { available: boolean; total: number; acquired: number; idle: number; max: number; acquire_wait_seconds: number; empty_acquire_count: number; cancelled_acquire_count: number };
    redis: { available: boolean; total: number; idle: number; pending: number; hits: number; misses: number; timeouts: number; wait_seconds: number };
  };
  rotation: { available: boolean; active_project_key_jobs: number; active_hierarchy_key_jobs: number; pending_secret_replacements: number; pending_lease_revocations: number; failed_leases_last_day: number };
  worker_telemetry_available: boolean;
  worker_telemetry?: { service: string; uptime_seconds: number; jobs: { kind: string; runs: number; failures: number; worked_batches: number; average_duration_seconds: number }[] };
  active_alerts: string[];
};

function elapsed(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "Unavailable";
  const total = Math.floor(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const remainder = total % 60;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${remainder}s`;
  return `${remainder}s`;
}

const ms = (seconds: number) => `${(seconds * 1000).toFixed(1)} ms`;
const componentTone = (status: ComponentStatus["status"]): Tone => (status === "ready" ? "ok" : status === "not_configured" ? "neutral" : "bad");

export function ObservabilityPage() {
  const overview = useQuery({
    queryKey: ["osiris-overview"],
    queryFn: () => request<TelemetryOverview>("/api/v1/system/observability"),
    refetchInterval: 15_000,
    retry: false,
  });

  if (overview.isPending) return <Card className="text-sm text-muted">Loading live OSIRIS telemetry…</Card>;
  if (overview.isError) return <Alert tone="bad" title="OSIRIS data unavailable">{overview.error instanceof APIError ? overview.error.message : "Rivergate could not read operational telemetry."}</Alert>;

  const { api, pools, rotation, components, worker_telemetry: worker } = overview.data;
  const data = overview.data;
  const pgHot = pools.postgres.available && pools.postgres.max > 0 && pools.postgres.acquired / pools.postgres.max >= 0.9;
  const rotationWork = rotation.available && (rotation.pending_lease_revocations > 0 || rotation.failed_leases_last_day > 0);
  const hasNotConfigured = components.some((component) => component.status === "not_configured");

  return (
    <section className="grid gap-6" aria-labelledby="osiris-title">
      <PageHeader
        eyebrow="OSIRIS · Observability"
        id="osiris-title"
        title="Live service health"
        description="Live Rivergate health and telemetry; process totals reset on restart. Backup, restoration and key recovery are planned OSIRIS capabilities and are not available in this build."
        actions={<p className="tabular text-[11px] text-dim">Updated {new Date(data.sampled_at).toLocaleTimeString()} · refreshes every 15s</p>}
      />

      {data.active_alerts.length > 0 && (
        <Alert title="Needs attention"><ul className="grid gap-1">{data.active_alerts.map((alert) => <li key={alert}>{alert}</li>)}</ul></Alert>
      )}

      <div>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-dim">API</h3>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Stat label="API requests" value={api.requests_since_start.toLocaleString()} detail={`Process uptime ${elapsed(api.uptime_seconds)}`} />
          <Stat label="Server errors" value={api.server_errors_since_start.toLocaleString()} detail="HTTP 5xx since process start" tone={api.server_errors_since_start > 0 ? "warn" : "neutral"} />
          <Stat label="Average request time" value={ms(api.average_request_seconds)} detail="Since API process start" />
          <Stat label="Telemetry exports" value={api.otlp_export_configured ? "OTLP configured" : "Scrape only"} detail={`logs ${api.otlp_logs_configured ? "on" : "off"} · metrics ${api.otlp_metrics_configured ? "on" : "off"} · traces ${api.otlp_traces_configured ? "on" : "off"} · Prometheus ${api.prometheus_scrape_configured ? "on" : "off"}`} />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card aria-labelledby="pg-pool">
          <CardHeader id="pg-pool" title="PostgreSQL pool" description="Connections acquired of the configured maximum." action={pools.postgres.available ? <StatusPill tone={pgHot ? "warn" : "ok"}>{pgHot ? "Near capacity" : "Healthy"}</StatusPill> : <StatusPill tone="neutral">Not sampled</StatusPill>} />
          {pools.postgres.available ? <>
            <p className="tabular text-2xl font-semibold">{`${pools.postgres.acquired} / ${pools.postgres.max} acquired`}</p>
            <div className="mt-3"><Meter label="PostgreSQL connections acquired" max={pools.postgres.max} value={pools.postgres.acquired} /></div>
            <p className="mt-3 text-xs leading-5 text-dim">{pools.postgres.idle} idle · {pools.postgres.empty_acquire_count.toLocaleString()} waits for a free connection · {ms(pools.postgres.acquire_wait_seconds)} cumulative wait</p>
          </> : <p className="text-sm text-dim">Pool stats have not been sampled.</p>}
        </Card>
        <Card aria-labelledby="redis-pool">
          <CardHeader id="redis-pool" title="Redis pool" description="Connection pool state and cache activity." action={pools.redis.available ? <StatusPill tone={pools.redis.timeouts > 0 ? "warn" : "ok"}>{pools.redis.timeouts > 0 ? "Timeouts seen" : "Healthy"}</StatusPill> : <StatusPill tone="neutral">Not sampled</StatusPill>} />
          {pools.redis.available ? <>
            <p className="tabular text-2xl font-semibold">{`${pools.redis.total} connections`}</p>
            <p className="mt-3 text-xs leading-5 text-dim">{pools.redis.idle} idle · {pools.redis.pending} pending · {pools.redis.timeouts.toLocaleString()} timeouts · {ms(pools.redis.wait_seconds)} cumulative wait</p>
            <p className="mt-1 text-xs leading-5 text-dim">{pools.redis.hits.toLocaleString()} hits · {pools.redis.misses.toLocaleString()} misses from the connection pool</p>
          </> : <p className="text-sm text-dim">Pool stats have not been sampled.</p>}
        </Card>
      </div>

      <div>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-dim">Rotation and leases</h3>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          <Stat label="Project key rotation" value={rotation.available ? `${rotation.active_project_key_jobs} active` : "Unavailable"} detail="Aggregate running project key rewrap jobs" />
          <Stat label="Key hierarchy rotation" value={rotation.available ? `${rotation.active_hierarchy_key_jobs} active` : "Unavailable"} detail="Aggregate running organization/root key rewrap jobs" />
          <Stat label="Replacement and lease work" value={rotation.available ? `${rotation.pending_secret_replacements} replacements` : "Unavailable"} detail={rotation.available ? `${rotation.pending_lease_revocations} revocations pending · ${rotation.failed_leases_last_day} lease failures in 24h` : "Rotation state query is unavailable."} tone={rotationWork ? "warn" : "neutral"} />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <Card aria-labelledby="components-title">
          <CardHeader id="components-title" title="Services and dependencies" description="Sampled from live health checks." />
          <ul className="divide-y divide-line">{components.map((component) => <li className="flex items-center justify-between gap-3 py-3" key={component.name}><span className="text-sm capitalize">{component.name}</span><StatusPill tone={componentTone(component.status)}>{component.status.replaceAll("_", " ")}</StatusPill></li>)}</ul>
          {hasNotConfigured && <p className="mt-3 text-xs leading-5 text-dim">A missing optional worker health URL is shown as not configured. Configure it to include worker readiness here.</p>}
        </Card>

        <Card aria-labelledby="worker-jobs-title">
          <CardHeader id="worker-jobs-title" title="Worker and rotation jobs" description="Process-lifetime batch results and average duration." />
          {!data.worker_telemetry_available || !worker ? <Alert title="Worker job telemetry unavailable">Check the private worker health endpoint.</Alert> : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[480px] text-left text-sm">
                <thead className="text-xs text-dim"><tr><th className="py-2 font-medium">Job</th><th className="py-2 text-right font-medium">Runs</th><th className="py-2 text-right font-medium">Failures</th><th className="py-2 text-right font-medium">Batches</th><th className="py-2 text-right font-medium">Avg duration</th></tr></thead>
                <tbody className="tabular divide-y divide-line">{worker.jobs.map((job) => <tr key={job.kind}><th className="py-3 font-medium capitalize">{job.kind.replaceAll("_", " ")}</th><td className="py-3 text-right text-muted">{job.runs.toLocaleString()}</td><td className={`py-3 text-right ${job.failures > 0 ? "font-semibold text-warn" : "text-muted"}`}>{job.failures.toLocaleString()}</td><td className="py-3 text-right text-muted">{job.worked_batches.toLocaleString()}</td><td className="py-3 text-right text-muted">{ms(job.average_duration_seconds)}</td></tr>)}</tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader title="Export and privacy" />
        <p className="text-sm leading-6 text-muted">Scrape metrics from each process on its private metrics listener. Configure an OTLP HTTP collector with the standard OpenTelemetry endpoint variables to export logs, metrics and sampled traces. Rivergate keeps structured logs on stdout and adds trace and span IDs when a sampled request span is active.</p>
        <p className="mt-2 text-xs leading-5 text-dim">Telemetry labels use route templates, methods, response classes, dependency names and fixed worker job kinds. Secret values, request bodies, tenant IDs and secret identifiers are not recorded.</p>
      </Card>
    </section>
  );
}
