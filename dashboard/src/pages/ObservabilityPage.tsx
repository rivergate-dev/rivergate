import { useQuery } from "@tanstack/react-query";
import { APIError, request } from "../lib/api";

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

export function ObservabilityPage() {
  const overview = useQuery({
    queryKey: ["thoth-overview"],
    queryFn: () => request<TelemetryOverview>("/api/v1/system/observability"),
    refetchInterval: 15_000,
    retry: false,
  });

  if (overview.isPending) return <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-6 text-sm text-slate-400">Loading live THOTH telemetry…</section>;
  if (overview.isError) return <section className="rounded-2xl border border-rose-400/20 bg-rose-400/5 p-6"><h2 className="font-semibold text-rose-100">THOTH data unavailable</h2><p className="mt-2 text-sm text-rose-200/80">{overview.error instanceof APIError ? overview.error.message : "Rivergate could not read operational telemetry."}</p></section>;

  const data = overview.data;
  const unhealthy = data.components.filter((component) => component.status !== "ready");
  return (
    <section className="grid gap-6" aria-labelledby="thoth-title">
      <header>
        <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">THOTH · Observability</p>
        <h2 className="mt-2 text-2xl font-semibold text-white" id="thoth-title">Live service health</h2>
        <p className="mt-2 text-sm text-slate-400">Current API process and dependency signals. Request totals reset when the API process restarts.</p>
      </header>

      {data.active_alerts.length > 0 && <section className="rounded-2xl border border-amber-300/20 bg-amber-300/[0.05] p-5" aria-label="Active alerts"><h3 className="font-semibold text-amber-100">Needs attention</h3><ul className="mt-3 grid gap-2 text-sm text-amber-100/80">{data.active_alerts.map((alert) => <li key={alert}>{alert}</li>)}</ul></section>}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard title="API requests" value={data.api.requests_since_start.toLocaleString()} detail={`Process uptime ${elapsed(data.api.uptime_seconds)}`} />
        <MetricCard title="Server errors" value={data.api.server_errors_since_start.toLocaleString()} detail="HTTP 5xx since process start" alert={data.api.server_errors_since_start > 0} />
        <MetricCard title="Average request time" value={`${(data.api.average_request_seconds * 1000).toFixed(1)} ms`} detail="Since API process start" />
        <MetricCard title="Telemetry exports" value={data.api.otlp_export_configured ? "OTLP configured" : "Scrape only"} detail={`logs ${data.api.otlp_logs_configured ? "on" : "off"} · metrics ${data.api.otlp_metrics_configured ? "on" : "off"} · traces ${data.api.otlp_traces_configured ? "on" : "off"} · Prometheus ${data.api.prometheus_scrape_configured ? "on" : "off"}`} />
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <MetricCard title="PostgreSQL pool" value={data.pools.postgres.available ? `${data.pools.postgres.acquired} / ${data.pools.postgres.max} acquired` : "Unavailable"} detail={data.pools.postgres.available ? `${data.pools.postgres.idle} idle · ${data.pools.postgres.empty_acquire_count.toLocaleString()} waits for a free connection · ${(data.pools.postgres.acquire_wait_seconds * 1000).toFixed(1)} ms cumulative wait` : "Pool stats have not been sampled."} alert={data.pools.postgres.available && data.pools.postgres.max > 0 && data.pools.postgres.acquired / data.pools.postgres.max >= 0.9} />
        <MetricCard title="Redis pool" value={data.pools.redis.available ? `${data.pools.redis.total} connections` : "Unavailable"} detail={data.pools.redis.available ? `${data.pools.redis.idle} idle · ${data.pools.redis.pending} pending · ${data.pools.redis.timeouts.toLocaleString()} timeouts · ${(data.pools.redis.wait_seconds * 1000).toFixed(1)} ms cumulative wait` : "Pool stats have not been sampled."} alert={data.pools.redis.available && data.pools.redis.timeouts > 0} />
        <MetricCard title="Redis activity" value={data.pools.redis.available ? `${data.pools.redis.hits.toLocaleString()} hits` : "Unavailable"} detail={data.pools.redis.available ? `${data.pools.redis.misses.toLocaleString()} misses from the connection pool` : "Pool stats have not been sampled."} />
        <MetricCard title="Project key rotation" value={data.rotation.available ? `${data.rotation.active_project_key_jobs} active` : "Unavailable"} detail="Aggregate running project key rewrap jobs" />
        <MetricCard title="Key hierarchy rotation" value={data.rotation.available ? `${data.rotation.active_hierarchy_key_jobs} active` : "Unavailable"} detail="Aggregate running organization/root key rewrap jobs" />
        <MetricCard title="Replacement and lease work" value={data.rotation.available ? `${data.rotation.pending_secret_replacements} replacements` : "Unavailable"} detail={data.rotation.available ? `${data.rotation.pending_lease_revocations} revocations pending · ${data.rotation.failed_leases_last_day} lease failures in 24h` : "Rotation state query is unavailable."} alert={data.rotation.available && (data.rotation.pending_lease_revocations > 0 || data.rotation.failed_leases_last_day > 0)} />
      </div>

      <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="components-title">
        <div className="flex flex-wrap items-end justify-between gap-2"><div><h3 className="font-semibold text-white" id="components-title">Services and dependencies</h3><p className="mt-1 text-xs text-slate-500">Sampled from live health checks; no synthetic values.</p></div><p className="text-[10px] text-slate-500">Updated {new Date(data.sampled_at).toLocaleTimeString()}</p></div>
        <div className="mt-4 divide-y divide-white/6">{data.components.map((component) => <div className="flex items-center justify-between gap-3 py-3" key={component.name}><span className="text-sm capitalize text-slate-200">{component.name}</span><span className={`rounded-full border px-2.5 py-1 text-[10px] uppercase tracking-wider ${component.status === "ready" ? "border-emerald-300/20 text-emerald-200" : "border-amber-300/20 text-amber-100"}`}>{component.status.replaceAll("_", " ")}</span></div>)}</div>
        {unhealthy.length > 0 && <p className="mt-4 text-xs text-slate-500">A missing optional worker health URL is shown as not configured. Configure it to include worker readiness here.</p>}
      </section>

      <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="worker-jobs-title">
        <div><h3 className="font-semibold text-white" id="worker-jobs-title">Worker and rotation jobs</h3><p className="mt-1 text-xs text-slate-500">Real process-lifetime batch results and average duration.</p></div>
        {!data.worker_telemetry_available || !data.worker_telemetry ? <p className="mt-4 text-sm text-amber-100/80">Worker job telemetry is unavailable. Check the private worker health endpoint.</p> : <div className="mt-4 overflow-x-auto"><table className="w-full min-w-[620px] text-left text-sm"><thead className="text-xs text-slate-500"><tr><th className="py-2 font-medium">Job</th><th className="py-2 font-medium">Runs</th><th className="py-2 font-medium">Failures</th><th className="py-2 font-medium">Worked batches</th><th className="py-2 font-medium">Average duration</th></tr></thead><tbody className="divide-y divide-white/6">{data.worker_telemetry.jobs.map((job) => <tr key={job.kind}><th className="py-3 font-medium text-slate-200">{job.kind.replaceAll("_", " ")}</th><td className="py-3 text-slate-300">{job.runs.toLocaleString()}</td><td className={`py-3 ${job.failures > 0 ? "text-amber-100" : "text-slate-300"}`}>{job.failures.toLocaleString()}</td><td className="py-3 text-slate-300">{job.worked_batches.toLocaleString()}</td><td className="py-3 text-slate-300">{(job.average_duration_seconds * 1000).toFixed(1)} ms</td></tr>)}</tbody></table></div>}
      </section>

      <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5">
        <h3 className="font-semibold text-white">Export and privacy</h3>
        <p className="mt-2 text-sm leading-6 text-slate-400">Scrape metrics from each process on its private metrics listener. Configure an OTLP HTTP collector with the standard OpenTelemetry endpoint variables to export logs, metrics and sampled traces. Rivergate keeps structured logs on stdout and adds trace and span IDs when a sampled request span is active.</p>
        <p className="mt-2 text-xs leading-5 text-slate-500">Telemetry labels use route templates, methods, response classes, dependency names and fixed worker job kinds. Secret values, request bodies, tenant IDs and secret identifiers are not recorded.</p>
      </section>
    </section>
  );
}

function MetricCard({ title, value, detail, alert = false }: { title: string; value: string; detail: string; alert?: boolean }) {
  return <article className={`rounded-2xl border bg-[#0d1423] p-5 ${alert ? "border-amber-300/20" : "border-white/8"}`}><h3 className="text-xs font-medium text-slate-400">{title}</h3><p className={`mt-4 text-2xl font-semibold ${alert ? "text-amber-100" : "text-white"}`}>{value}</p><p className="mt-2 text-xs leading-5 text-slate-500">{detail}</p></article>;
}
