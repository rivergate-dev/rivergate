import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { APIError, orgPath, request, type AuditEntry, type KeyMetadata, type Organization } from "../lib/api";

function ErrorNotice({ error }: { error: unknown }) {
  if (!error) return null;
  return <p className="mt-3 rounded-lg border border-rose-400/20 bg-rose-400/5 px-3 py-2 text-sm text-rose-200" role="alert">{error instanceof APIError ? error.message : "Rivergate could not load this information."}</p>;
}

export function SecurityPage({ organization }: { organization: Organization | null }) {
  const keys = useQuery({
    queryKey: ["keys", organization?.id],
    queryFn: () => request<{ items: KeyMetadata[] }>(`${orgPath(organization!.id)}/keys`),
    enabled: !!organization,
  });
  const events = useInfiniteQuery({
    queryKey: ["audit-events", organization?.id],
    initialPageParam: 0,
    queryFn: ({ pageParam }) => request<{ items: AuditEntry[]; next_before: number }>(`${orgPath(organization!.id)}/audit?limit=50${pageParam ? `&before=${pageParam}` : ""}`),
    getNextPageParam: (page) => page.next_before || undefined,
    enabled: !!organization,
  });
  const auditItems = events.data?.pages.flatMap((page) => page.items) ?? [];

  if (!organization) return <div className="rounded-2xl border border-dashed border-white/12 p-7 text-sm text-slate-400">Select an organization to view its key metadata and audit events.</div>;

  return (
    <section className="grid gap-6">
      <header><p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">ANUBIS · Security</p><h2 className="mt-2 text-2xl font-semibold text-white">Keys and audit</h2><p className="mt-2 text-sm text-slate-400">This view contains key references and audit metadata only. Key bytes and secret values are never included.</p></header>
      <div className="grid gap-6 xl:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
        <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="key-title">
          <h3 className="font-semibold text-white" id="key-title">Encryption key metadata</h3>
          <p className="mt-1 text-xs text-slate-500">Wrapped key material is excluded. Key rotation controls are not available in this phase.</p>
          <ErrorNotice error={keys.error} />
          <div className="mt-4 grid gap-3">
            {keys.data?.items.map((key) => <article className="rounded-xl border border-white/8 bg-black/10 p-3" key={`${key.id}:${key.version}`}>
              <div className="flex flex-wrap items-start justify-between gap-2"><div><h4 className="text-sm font-medium text-slate-200">{key.type === "organization_kek" ? "Organization KEK" : "Project key"} · v{key.version}</h4><p className="mt-1 font-mono text-[10px] text-slate-500">{key.id}</p></div><span className="rounded-full bg-emerald-300/10 px-2 py-1 text-[9px] uppercase tracking-wider text-emerald-200">{key.status}</span></div>
              <p className="mt-2 text-[10px] text-slate-500">{key.project_id ? `Project ${key.project_id} · ` : "Organization scope · "}Parent {key.parent_key_id} v{key.parent_key_version}</p>
              <p className="mt-1 text-[10px] text-slate-600">Created {new Date(key.created_at).toLocaleString()}</p>
            </article>)}
            {keys.data?.items.length === 0 && <p className="py-4 text-xs text-slate-500">No key metadata is available for this organization.</p>}
          </div>
        </section>

        <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="audit-title">
          <h3 className="font-semibold text-white" id="audit-title">Security audit events</h3>
          <p className="mt-1 text-xs text-slate-500">Durable PostgreSQL audit records, ordered newest first. Reading this list is recorded in the system audit chain.</p>
          <ErrorNotice error={events.error} />
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-xs">
              <thead className="border-b border-white/10 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="px-2 py-2">When</th><th className="px-2 py-2">Action</th><th className="px-2 py-2">Actor</th><th className="px-2 py-2">Resource</th><th className="px-2 py-2">Result</th><th className="px-2 py-2">Sequence</th></tr></thead>
              <tbody className="divide-y divide-white/5">
                {auditItems.map((entry) => <tr key={entry.id}>
                  <td className="whitespace-nowrap px-2 py-3 text-slate-400">{new Date(entry.occurred_at).toLocaleString()}</td>
                  <td className="px-2 py-3 text-slate-200">{entry.action}</td>
                  <td className="px-2 py-3 text-slate-400"><span className="block">{entry.actor_type}</span><span className="font-mono text-[9px] text-slate-600">{entry.actor_id}</span></td>
                  <td className="px-2 py-3 text-slate-400"><span className="block">{entry.resource_type}</span><span className="font-mono text-[9px] text-slate-600">{entry.resource_id}</span></td>
                  <td className="px-2 py-3 text-slate-300">{entry.outcome}</td><td className="px-2 py-3 font-mono text-slate-500">{entry.sequence}</td>
                </tr>)}
                {auditItems.length === 0 && !events.isLoading && <tr><td className="px-2 py-5 text-slate-500" colSpan={6}>No audit events found.</td></tr>}
              </tbody>
            </table>
          </div>
          {events.hasNextPage && <button className="mt-4 rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-200 disabled:opacity-50" disabled={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()} type="button">{events.isFetchingNextPage ? "Loading…" : "Load older events"}</button>}
          {events.isError && <button className="ml-2 mt-4 text-xs text-cyan-200" onClick={() => void events.refetch()} type="button">Retry</button>}
        </section>
      </div>
    </section>
  );
}
