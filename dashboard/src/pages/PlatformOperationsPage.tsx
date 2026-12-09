import { useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, request } from "../lib/api";
import { useState } from "react";
import { Alert, Button, Card, CardHeader, EmptyState, Meter, PageHeader, Stat, StatusPill, type Tone } from "../components/ui";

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
    secret_operations_since_start: number;
    secret_failures_since_start: number;
    key_operations_since_start: number;
    key_failures_since_start: number;
    horus_operations_since_start: number;
    horus_failures_since_start: number;
  };
  components: ComponentStatus[];
  pools: {
    postgres: { available: boolean; total: number; acquired: number; idle: number; max: number; acquire_wait_seconds: number; empty_acquire_count: number; cancelled_acquire_count: number };
    redis: { available: boolean; total: number; idle: number; pending: number; hits: number; misses: number; timeouts: number; wait_seconds: number };
  };
  rotation: { available: boolean; active_project_key_jobs: number; active_hierarchy_key_jobs: number; pending_secret_replacements: number; pending_lease_revocations: number; failed_leases_last_day: number };
  horus: { available: boolean; active_authorities: number; active_certificates: number; expiring_within_30_days: number; issued_last_24_hours: number; renewed_last_24_hours: number; revoked_last_24_hours: number };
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

export function PlatformOperationsPage() {
  const overview = useQuery({
    queryKey: ["platform-overview"],
    queryFn: () => request<TelemetryOverview>("/api/v1/system/observability"),
    refetchInterval: 15_000,
    retry: false,
  });

  if (overview.isPending) return <Card className="text-sm text-muted">Loading platform health…</Card>;
  if (overview.isError) return <Alert tone="bad" title="Platform health unavailable">{overview.error instanceof APIError ? overview.error.message : "Rivergate could not read operational telemetry."}</Alert>;

  const { api, pools, rotation, components, worker_telemetry: worker } = overview.data;
  const data = overview.data;
  const pgHot = pools.postgres.available && pools.postgres.max > 0 && pools.postgres.acquired / pools.postgres.max >= 0.9;
  const rotationWork = rotation.available && (rotation.pending_lease_revocations > 0 || rotation.failed_leases_last_day > 0);
  const hasNotConfigured = components.some((component) => component.status === "not_configured");

  return (
    <section className="grid gap-6" aria-labelledby="platform-operations-title">
      <PageHeader
        eyebrow="Platform operations"
        id="platform-operations-title"
        title="Rivergate service health and recovery"
        description="Deployment-wide process and dependency health for platform administrators. Organization-specific ANUBIS and HORUS signals live in each organization's OSIRIS dashboard."
        actions={<p className="tabular text-[11px] text-dim">Updated {new Date(data.sampled_at).toLocaleTimeString()} · refreshes every 15s</p>}
      />

      {data.active_alerts.length > 0 && (
        <Alert title="Needs attention"><ul className="grid gap-1">{data.active_alerts.map((alert) => <li key={alert}>{alert}</li>)}</ul></Alert>
      )}

      <div>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-dim">API</h3>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Stat label="API requests" value={api.requests_since_start.toLocaleString()} detail={`Process uptime ${elapsed(api.uptime_seconds)}`} />
          <Stat label="Average request rate" value={`${(api.requests_since_start / Math.max(api.uptime_seconds, 1)).toFixed(2)} req/s`} detail="Process-lifetime mean; Prometheus provides time-window rates" />
          <Stat label="Server errors" value={api.server_errors_since_start.toLocaleString()} detail="HTTP 5xx since process start" tone={api.server_errors_since_start > 0 ? "warn" : "neutral"} />
          <Stat label="Average request time" value={ms(api.average_request_seconds)} detail="Since API process start" />
          <Stat label="Secret operations" value={api.secret_operations_since_start.toLocaleString()} detail={`${api.secret_failures_since_start.toLocaleString()} failed · since API start`} tone={api.secret_failures_since_start > 0 ? "warn" : "neutral"} />
          <Stat label="Key operations" value={api.key_operations_since_start.toLocaleString()} detail={`${api.key_failures_since_start.toLocaleString()} failed · since API start`} tone={api.key_failures_since_start > 0 ? "warn" : "neutral"} />
          <Stat label="HORUS operations" value={api.horus_operations_since_start.toLocaleString()} detail={`${api.horus_failures_since_start.toLocaleString()} failed · since API start`} tone={api.horus_failures_since_start > 0 ? "warn" : "neutral"} />
          <Stat label="Telemetry exports" value={api.otlp_export_configured ? "OTLP configured" : "Scrape only"} detail={`logs ${api.otlp_logs_configured ? "on" : "off"} · metrics ${api.otlp_metrics_configured ? "on" : "off"} · traces ${api.otlp_traces_configured ? "on" : "off"} · Prometheus ${api.prometheus_scrape_configured ? "on" : "off"}`} />
        </div>
      </div>

      <div>
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-dim">HORUS certificate lifecycle</h3>
        {!data.horus.available ? <Alert title="HORUS lifecycle metrics unavailable">Certificate lifecycle state could not be sampled from PostgreSQL.</Alert> : <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          <Stat label="Active certificate authorities" value={data.horus.active_authorities.toLocaleString()} detail="Rivergate managed and external trust records" />
          <Stat label="Active certificates" value={data.horus.active_certificates.toLocaleString()} detail={`${data.horus.expiring_within_30_days.toLocaleString()} expire within 30 days`} tone={data.horus.expiring_within_30_days > 0 ? "warn" : "neutral"} />
          <Stat label="Certificates · 24 hours" value={data.horus.issued_last_24_hours.toLocaleString()} detail={`${data.horus.renewed_last_24_hours.toLocaleString()} renewals · ${data.horus.revoked_last_24_hours.toLocaleString()} revocations`} />
        </div>}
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
      <RecoveryWorkspace />
    </section>
  );
}

type RecoveryStatus = {
  sampled_at: string;
  enabled: boolean;
  restore_enabled: boolean;
  tool_ready: boolean;
  tool_error?: string;
  backup_interval: string;
  backup_interval_seconds: number;
  retention_count: number;
  encryption: string;
  encryption_key_id?: string;
  required_root_keys: { id: string; version: number }[];
  latest_backup_at?: string;
  latest_verified_at?: string;
  pending_jobs: number;
  last_restore_exercise?: { id: string; backup_id: string; target_database: string; status: string; report: { checks?: Record<string, number | boolean> }; started_at: string; completed_at?: string };
  recovery_notice: string;
};
type RecoveryBackup = {
  id: string;
  status: string;
  manifest: {
    format_version: number; created_at: string; database_name: string; schema_version: number;
    database_bytes: number; configuration_bytes: number; encryption: string; encryption_key_id: string;
    required_root_keys: { id: string; version: number }[]; audit_checkpoint_count: number;
    audit_signer_key_ids: string[]; organizations: number; projects: number; secret_versions: number;
    key_records: number; certificate_authorities: number; certificates: number;
  };
  encrypted_bytes: number;
  created_at: string;
  verified_at?: string;
};
type RecoveryJob = { id: string; type: string; backup_id?: string; requested_by: string; status: string; error_code?: string; result: { message?: string; checks?: Record<string, number | boolean> }; created_at: string; started_at?: string; completed_at?: string };
const recoveryPath = "/api/v1/system/recovery/";
const recoveredDate = (value?: string) => value ? new Date(value).toLocaleString() : "—";
const bytesLabel = (value: number) => value < 1024 ** 2 ? `${(value / 1024).toFixed(1)} KiB` : `${(value / (1024 ** 2)).toFixed(1)} MiB`;

function RecoveryWorkspace() {
  const client = useQueryClient();
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState("");
  const status = useQuery({ queryKey: ["platform-recovery-status"], queryFn: () => request<RecoveryStatus>(recoveryPath), refetchInterval: 15_000, retry: false });
  const backups = useQuery({ queryKey: ["platform-backups"], queryFn: () => request<{ items: RecoveryBackup[] }>(`${recoveryPath}backups`), refetchInterval: 15_000, retry: false });
  const jobs = useQuery({ queryKey: ["platform-recovery-jobs"], queryFn: () => request<{ items: RecoveryJob[] }>(`${recoveryPath}jobs`), refetchInterval: 5_000, retry: false });

  async function runAction(action: string, path: string) {
    setBusy(action);
    setMessage("");
    try {
      await request(path, "POST", {});
      setMessage(`${action} queued. The worker will update its status here.`);
      await Promise.all([
        client.invalidateQueries({ queryKey: ["platform-recovery-status"] }),
        client.invalidateQueries({ queryKey: ["platform-recovery-jobs"] }),
      ]);
    } catch (error) {
      setMessage(error instanceof APIError ? error.message : `${action} could not be queued.`);
    } finally { setBusy(""); }
  }

  if (status.isPending) return <Card><CardHeader title="Platform recovery" description="Loading the recovery catalog and configured custody metadata." /></Card>;
  if (status.isError) return <Card><CardHeader title="Platform recovery" /><Alert tone="bad" title="Recovery status unavailable">{status.error instanceof APIError ? status.error.message : "Rivergate could not read the recovery catalog."}</Alert></Card>;
  const data = status.data;
  const failedJobs = jobs.data?.items.filter((job) => job.status === "failed") ?? [];
  const intervalMillis = data.backup_interval_seconds * 1000;
  const stale = data.enabled && (!data.latest_backup_at || new Date(data.sampled_at).getTime() - new Date(data.latest_backup_at).getTime() > intervalMillis * 1.5);

  return <section className="grid gap-4" aria-labelledby="platform-recovery-title">
    <div className="flex flex-wrap items-end justify-between gap-3"><div><h2 className="text-base font-semibold" id="platform-recovery-title">Platform backup and recovery</h2><p className="mt-1 text-xs text-muted">Rivergate deployment state only. Backups are encrypted before storage.</p></div>
      <div className="flex gap-2"><Button disabled={!data.enabled || !data.tool_ready || !!busy} onClick={() => void runAction("Backup", `${recoveryPath}backups`)} variant="primary">{busy === "Backup" ? "Queueing…" : "Run backup"}</Button></div>
    </div>
    {message && <Alert title={message} tone={message.includes("could not") ? "bad" : "warn"} />}
    {!data.enabled && <Alert title="Encrypted backups are not configured" tone="warn">Set PLATFORM_BACKUP_DIR and PLATFORM_BACKUP_KEY_FILE on the API and worker. The key file must be a separate 32-byte, mode 0600 secret. Mount the backup directory as persistent private storage.</Alert>}
    {data.enabled && !data.tool_ready && <Alert title="PostgreSQL backup tools unavailable" tone="bad">{data.tool_error}</Alert>}
    {stale && <Alert title="Backup is missing or stale" tone="warn">No successful backup was recorded within the configured {data.backup_interval} interval.</Alert>}
    {failedJobs.length > 0 && <Alert title={`${failedJobs.length} recovery job${failedJobs.length === 1 ? "" : "s"} failed`} tone="bad">Most recent failure: {failedJobs[0].type.replaceAll("_", " ")} · {failedJobs[0].error_code ?? "see worker logs"}.</Alert>}
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Stat label="Latest backup" value={data.latest_backup_at ? recoveredDate(data.latest_backup_at) : "None"} detail={`${data.pending_jobs} queued or running jobs`} tone={stale ? "warn" : "neutral"} />
      <Stat label="Latest integrity check" value={recoveredDate(data.latest_verified_at)} detail="Manifest MAC, encrypted data and pg_restore archive listing" />
      <Stat label="Retention" value={data.enabled ? `${data.retention_count} backups` : "Not configured"} detail={`Schedule interval ${data.backup_interval}`} />
      <Stat label="Isolated restore target" value={data.restore_enabled ? "Configured" : "Not configured"} detail="Restore rehearsal only; production is never overwritten" tone={data.restore_enabled ? "ok" : "warn"} />
    </div>
    {data.enabled && <Card>
      <CardHeader title="Encryption and key recovery references" description={`${data.encryption} · backup key fingerprint ${data.encryption_key_id ?? "unavailable"}`} />
      <p className="text-xs leading-5 text-muted">{data.recovery_notice}</p>
      <div className="mt-3 flex flex-wrap gap-2">{data.required_root_keys.length === 0 ? <StatusPill tone="neutral">No organization root references found</StatusPill> : data.required_root_keys.map((key) => <span className="rounded-md border border-line bg-bg px-2 py-1 font-mono text-[10px] text-muted" key={`${key.id}:${key.version}`}>{key.id} · v{key.version}</span>)}</div>
      <p className="mt-3 text-[11px] leading-5 text-dim">Root key bytes, audit signing private keys, Redis state and Kubernetes target Secret values are not in database backups. Protect the referenced key versions and their recovery instructions in a separate failure domain.</p>
    </Card>}
    <Card>
      <CardHeader title="Encrypted recovery points" description="Database, schema, secret-envelope, key hierarchy, HORUS and audit checkpoint metadata are captured in each manifest." />
      {backups.isError && <Alert tone="bad" title="Backup catalog unavailable">{backups.error instanceof APIError ? backups.error.message : "Could not load backup history."}</Alert>}
      {backups.data?.items.length === 0 && <EmptyState title="No backup records" detail="Run a backup to create the first encrypted recovery point." />}
      {backups.data && backups.data.items.length > 0 && <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-xs"><thead className="text-[10px] uppercase tracking-wide text-dim"><tr><th className="pb-2">Created</th><th className="pb-2">Status</th><th className="pb-2">Size</th><th className="pb-2">Contents</th><th className="pb-2">Actions</th></tr></thead><tbody className="divide-y divide-line">{backups.data.items.map((backup) => <tr key={backup.id}>
        <td className="py-3 pr-3"><p className="text-text">{recoveredDate(backup.created_at)}</p><p className="mt-1 font-mono text-[10px] text-dim">{backup.id}</p><p className="mt-1 text-[10px] text-dim">verified {recoveredDate(backup.verified_at)}</p></td>
        <td className="py-3 pr-3"><StatusPill tone={backup.status === "ready" ? "ok" : "bad"}>{backup.status}</StatusPill></td>
        <td className="py-3 pr-3 text-muted">{bytesLabel(backup.encrypted_bytes)}</td>
        <td className="py-3 pr-3 text-muted">{backup.manifest.organizations} orgs · {backup.manifest.secret_versions} secret versions · {backup.manifest.key_records} keys · {backup.manifest.certificates} certificates</td>
        <td className="py-3"><div className="flex gap-2"><Button disabled={!!busy || backup.status !== "ready"} onClick={() => void runAction("Verify", `${recoveryPath}backups/${encodeURIComponent(backup.id)}/verify`)}>Verify</Button><Button disabled={!!busy || !data.restore_enabled || backup.status !== "ready"} onClick={() => { if (window.confirm(`Restore ${backup.id} into the configured isolated database ${data.last_restore_exercise?.target_database ?? "rivergate_restore_*"}? The target must be empty.`)) void runAction("Restore rehearsal", `${recoveryPath}backups/${encodeURIComponent(backup.id)}/restore-tests`); }}>Restore test</Button></div></td>
      </tr>)}</tbody></table></div>}
    </Card>
    {data.last_restore_exercise && <Card><CardHeader title="Last restore exercise" description={`${data.last_restore_exercise.target_database} · ${recoveredDate(data.last_restore_exercise.started_at)}`} action={<StatusPill tone={data.last_restore_exercise.status === "passed" ? "ok" : data.last_restore_exercise.status === "failed" ? "bad" : "neutral"}>{data.last_restore_exercise.status}</StatusPill>} />
      <p className="text-xs leading-5 text-muted">Checks include schema compatibility, sample project-key unwrap, sample secret-envelope authentication, audit hash-chain verification and signed checkpoint verification.</p>
      {data.last_restore_exercise.report.checks && <div className="mt-3 flex flex-wrap gap-2">{Object.entries(data.last_restore_exercise.report.checks).map(([name, value]) => <span className="rounded-md border border-line bg-bg px-2 py-1 text-[10px] text-muted" key={name}>{name.replaceAll("_", " ")}: {String(value)}</span>)}</div>}
    </Card>}
    <Card><CardHeader title="Recent recovery jobs" description="Backup work runs asynchronously in the Rivergate worker." />
      {jobs.isError && <Alert tone="bad" title="Recovery jobs unavailable">{jobs.error instanceof APIError ? jobs.error.message : "Could not load recovery job history."}</Alert>}
      {jobs.data?.items.length === 0 && <p className="text-xs text-dim">No recovery jobs recorded.</p>}
      {jobs.data && jobs.data.items.length > 0 && <ul className="divide-y divide-line">{jobs.data.items.slice(0, 8).map((job) => <li className="flex flex-wrap items-center justify-between gap-3 py-2.5" key={job.id}><div><p className="text-xs font-medium text-text">{job.type.replaceAll("_", " ")} {job.backup_id && <span className="font-mono text-[10px] text-dim">· {job.backup_id}</span>}</p><p className="mt-1 text-[10px] text-dim">{recoveredDate(job.created_at)} · requested by {job.requested_by}</p>{job.error_code && <p className="mt-1 text-[10px] text-bad">{job.error_code}</p>}</div><StatusPill tone={job.status === "completed" ? "ok" : job.status === "failed" ? "bad" : "neutral"}>{job.status}</StatusPill></li>)}</ul>}
    </Card>
  </section>;
}
