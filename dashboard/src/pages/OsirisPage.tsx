import { useQuery } from "@tanstack/react-query";
import { Activity, BadgeCheck, KeyRound, Server } from "lucide-react";
import { APIError, orgPath, request, type Organization } from "../lib/api";
import { Alert, Card, CardHeader, EmptyState, PageHeader, Stat, StatusPill, type Tone } from "../components/ui";

type ComponentStatus = { name: string; status: "ready" | "unavailable" | "not_configured" };
type RequestSummary = { requests_24_hours: number; average_ms: number; p95_ms: number };
type OperationSummary = { operations_24_hours: number; failures_24_hours: number };
type TelemetryEvent = {
  occurred_at: string;
  component: "anubis" | "horus";
  action: string;
  outcome: string;
  route?: string;
  duration_ms?: number;
  trace_id?: string;
};
type Overview = {
  sampled_at: string;
  api: Record<string, RequestSummary>;
  usage_trend: { date: string; component: "anubis" | "horus"; requests: number }[];
  anubis: Record<string, OperationSummary>;
  horus: Record<string, OperationSummary>;
  authorities: { kind: string; status: string; count: number }[];
  expired_certificates: number;
  expiry_timeline: { date: string; count: number }[];
  events: TelemetryEvent[];
  components: ComponentStatus[];
  alerts: string[];
};

const zeroOperations: OperationSummary = { operations_24_hours: 0, failures_24_hours: 0 };
const labels: Record<string, string> = {
  secrets: "Secret operations",
  encryption: "KMS and encryption",
  dynamic_secrets: "Dynamic credentials",
  issuance: "Certificate issuance",
  renewal: "Certificate renewals",
  revocation: "Revocations",
  authority: "CA operations",
  acme: "ACME activity",
  dns_provider: "DNS provider activity",
};

function componentTone(status: ComponentStatus["status"]): Tone {
  return status === "ready" ? "ok" : status === "unavailable" ? "bad" : "neutral";
}

function dateTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function OperationCard({ title, summary }: { title: string; summary: OperationSummary }) {
  return <Card>
    <CardHeader title={title} action={<StatusPill tone={summary.failures_24_hours > 0 ? "warn" : "ok"}>{summary.failures_24_hours} failures</StatusPill>} />
    <p className="tabular text-2xl font-semibold">{summary.operations_24_hours.toLocaleString()}</p>
    <p className="mt-1 text-xs text-dim">Authorized operations in the last 24 hours</p>
  </Card>;
}

export function OsirisPage({ organization }: { organization: Organization | null }) {
  const overview = useQuery({
    queryKey: ["osiris-organization", organization?.id],
    queryFn: () => request<Overview>(`${orgPath(organization!.id)}/osiris/overview`),
    enabled: Boolean(organization),
    refetchInterval: 30_000,
    retry: false,
  });

  if (!organization) return <EmptyState title="Choose an organization" detail="OSIRIS shows telemetry only for an organization you can access." />;
  if (overview.isPending) return <Card className="text-sm text-muted">Loading OSIRIS for {organization.display_name}…</Card>;
  if (overview.isError) return <Alert tone="bad" title="Organization OSIRIS data unavailable">{overview.error instanceof APIError ? overview.error.message : "Rivergate could not read this organization's telemetry."}</Alert>;

  const data = overview.data;
  const anubisAPI = data.api.anubis ?? { requests_24_hours: 0, average_ms: 0, p95_ms: 0 };
  const horusAPI = data.api.horus ?? { requests_24_hours: 0, average_ms: 0, p95_ms: 0 };
  const sampledAt = new Date(data.sampled_at).getTime();
  const expirySoon = data.expiry_timeline.filter((item) => new Date(item.date).getTime() < sampledAt + 30 * 24 * 60 * 60 * 1000).reduce((sum, item) => sum + item.count, 0);
  const maxUsage = Math.max(1, ...data.usage_trend.map((item) => item.requests));

  return <section className="grid gap-6" aria-labelledby="osiris-title">
    <PageHeader
      eyebrow="OSIRIS · Organization observability"
      id="osiris-title"
      title={`${organization.display_name} health and activity`}
      description="ANUBIS, HORUS and API signals scoped to this organization. Platform dependency status is shared across Rivergate."
      actions={<p className="tabular text-[11px] text-dim">Updated {dateTime(data.sampled_at)} · refreshes every 30s</p>}
    />

    {data.alerts.length > 0 && <Alert tone="warn" title="Organization alerts"><ul className="grid gap-1">{data.alerts.map((item) => <li key={item}>{item}</li>)}</ul></Alert>}

    <div>
      <h2 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.14em] text-dim"><Activity size={14} />Overview and API performance</h2>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="ANUBIS API requests" value={anubisAPI.requests_24_hours.toLocaleString()} detail={`Mean ${anubisAPI.average_ms.toFixed(1)} ms · p95 ${anubisAPI.p95_ms.toFixed(1)} ms`} />
        <Stat label="HORUS API requests" value={horusAPI.requests_24_hours.toLocaleString()} detail={`Mean ${horusAPI.average_ms.toFixed(1)} ms · p95 ${horusAPI.p95_ms.toFixed(1)} ms`} />
        <Stat label="Certificates expiring" value={expirySoon.toLocaleString()} detail="Active certificates within 30 days" tone={expirySoon > 0 ? "warn" : "neutral"} />
        <Stat label="Expired certificates" value={data.expired_certificates.toLocaleString()} detail="Expired or past not-after date" tone={data.expired_certificates > 0 ? "bad" : "neutral"} />
        <Stat label="Recent operational events" value={data.events.length.toLocaleString()} detail="Organization-scoped ANUBIS and HORUS history" />
      </div>
    </div>

    <div>
      <h2 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.14em] text-dim"><KeyRound size={14} />ANUBIS · Secrets and KMS</h2>
      <div className="grid gap-4 md:grid-cols-3">
        <OperationCard title={labels.secrets} summary={data.anubis.secrets ?? zeroOperations} />
        <OperationCard title={labels.encryption} summary={data.anubis.encryption ?? zeroOperations} />
        <OperationCard title={labels.dynamic_secrets} summary={data.anubis.dynamic_secrets ?? zeroOperations} />
      </div>
      <p className="mt-2 text-xs leading-5 text-dim">Secret values, key material, credentials and authentication tokens are excluded. Workload authentication is not attributed to an organization until the workload performs an authorized organization-scoped operation.</p>
    </div>

    <div>
      <h2 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.14em] text-dim"><BadgeCheck size={14} />HORUS · Certificate lifecycle</h2>
      <div className="grid gap-4 md:grid-cols-3">
        <OperationCard title={labels.issuance} summary={data.horus.issuance ?? zeroOperations} />
        <OperationCard title={labels.renewal} summary={data.horus.renewal ?? zeroOperations} />
        <OperationCard title={labels.revocation} summary={data.horus.revocation ?? zeroOperations} />
        <OperationCard title={labels.acme} summary={data.horus.acme ?? zeroOperations} />
        <OperationCard title={labels.dns_provider} summary={data.horus.dns_provider ?? zeroOperations} />
      </div>
    </div>

    <div className="grid gap-4 xl:grid-cols-2">
      <Card>
        <CardHeader title="Certificate expiry timeline" description="Active certificates expiring in the next 90 days." />
        {data.expiry_timeline.length === 0 ? <p className="text-sm text-dim">No active certificates expire in this window.</p> : <div className="grid gap-2">{data.expiry_timeline.map((item) => <div className="grid grid-cols-[6rem_1fr_2.5rem] items-center gap-3" key={item.date}>
          <span className="text-xs text-muted">{new Date(item.date).toLocaleDateString()}</span>
          <div className="h-2 overflow-hidden rounded bg-surface-2"><div className="h-full rounded bg-brand" style={{ width: `${Math.max(4, item.count / Math.max(...data.expiry_timeline.map((entry) => entry.count)) * 100)}%` }} /></div>
          <span className="tabular text-right text-xs text-text">{item.count}</span>
        </div>)}</div>}
      </Card>
      <Card>
        <CardHeader title="Certificate authority health" description="Status grouped by CA type; this organization's hierarchy only." />
        {data.authorities.length === 0 ? <p className="text-sm text-dim">No certificate authorities are registered.</p> : <div className="grid gap-2">{data.authorities.map((item) => <div className="flex items-center justify-between rounded-lg border border-line px-3 py-2" key={`${item.kind}-${item.status}`}><span className="text-sm capitalize text-text">{item.kind} · {item.status}</span><span className="tabular text-sm text-muted">{item.count}</span></div>)}</div>}
      </Card>
    </div>

    <Card>
      <CardHeader title="Usage trend · 30 days" description="Successful organization-scoped ANUBIS and HORUS API requests." />
      {data.usage_trend.length === 0 ? <p className="text-sm text-dim">Request history will appear after an authorized ANUBIS or HORUS operation.</p> : <div className="grid gap-2">{data.usage_trend.slice(-20).map((item) => <div className="grid grid-cols-[6rem_4rem_1fr_3rem] items-center gap-3" key={`${item.date}-${item.component}`}>
        <span className="text-xs text-muted">{new Date(item.date).toLocaleDateString()}</span>
        <span className="text-[11px] uppercase text-dim">{item.component}</span>
        <div className="h-2 overflow-hidden rounded bg-surface-2"><div className={`h-full rounded ${item.component === "horus" ? "bg-ok" : "bg-brand"}`} style={{ width: `${Math.max(3, item.requests / maxUsage * 100)}%` }} /></div>
        <span className="tabular text-right text-xs text-text">{item.requests}</span>
      </div>)}</div>}
    </Card>

    <div>
      <h2 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.14em] text-dim"><Server size={14} />Shared Rivergate services</h2>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{data.components.map((item) => <Card className="flex items-center justify-between gap-3" key={item.name}><span className="text-sm capitalize text-text">{item.name}</span><StatusPill tone={componentTone(item.status)}>{item.status.replaceAll("_", " ")}</StatusPill></Card>)}</div>
      <p className="mt-2 text-xs text-dim">PostgreSQL, Redis and worker status describe the shared Rivergate deployment and do not reveal other organizations' activity.</p>
    </div>

    <Card>
      <CardHeader title="Events and trace references" description="Recent durable operation history and successful request traces for this organization." />
      {data.events.length === 0 ? <EmptyState title="No recent events" detail="ANUBIS and HORUS events will appear here when the organization uses those services." /> : <div className="overflow-x-auto"><table className="w-full min-w-[42rem] text-left text-xs">
        <thead className="text-dim"><tr><th className="pb-2 font-medium">Time</th><th className="pb-2 font-medium">Module</th><th className="pb-2 font-medium">Action</th><th className="pb-2 font-medium">Outcome</th><th className="pb-2 font-medium">Duration / trace</th></tr></thead>
        <tbody className="divide-y divide-line">{data.events.map((event, index) => <tr key={`${event.occurred_at}-${event.action}-${index}`}><td className="py-2.5 text-muted">{dateTime(event.occurred_at)}</td><td className="py-2.5 uppercase text-text">{event.component}</td><td className="max-w-xs truncate py-2.5 font-mono text-[11px] text-text" title={event.route ?? event.action}>{event.route ?? event.action}</td><td className="py-2.5 text-muted">{event.outcome}</td><td className="py-2.5 font-mono text-[10px] text-dim">{event.trace_id ? `${event.duration_ms?.toFixed(1) ?? "—"} ms · ${event.trace_id}` : "Audit event"}</td></tr>)}</tbody>
      </table></div>}
      <p className="mt-3 text-xs leading-5 text-dim">Trace references include the organization attribute in exported OpenTelemetry spans. Configure the OTLP collector and trace backend to enforce organization-based access before sharing trace access.</p>
    </Card>
  </section>;
}
