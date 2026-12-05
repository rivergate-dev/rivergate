import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { APIError, orgPath, projectPath, request, type AuditEntry, type KeyMetadata, type KeyRotationJob, type Organization, type Project } from "../lib/api";

function ErrorNotice({ error }: { error: unknown }) {
  if (!error) return null;
  return <p className="mt-3 rounded-lg border border-bad/30 bg-bad-soft px-3 py-2 text-sm text-bad" role="alert">{error instanceof APIError ? error.message : "Rivergate could not load this information."}</p>;
}

export function SecurityPage({ organization }: { organization: Organization | null }) {
  const client = useQueryClient();
  const [projectID, setProjectID] = useState("");
  const [rotationJobID, setRotationJobID] = useState("");
  const [rotationError, setRotationError] = useState<unknown>(null);
  const [rotationBusy, setRotationBusy] = useState(false);
  const projects = useQuery({
    queryKey: ["rotation-projects", organization?.id],
    queryFn: () => request<{ items: Project[] }>(`${orgPath(organization!.id)}/projects`),
    enabled: !!organization,
  });
  const rotation = useQuery({
    queryKey: ["project-key-rotation", organization?.id, projectID, rotationJobID],
    queryFn: () => request<KeyRotationJob>(`${projectPath(organization!.id, projectID)}/key-rotations/${encodeURIComponent(rotationJobID)}`),
    enabled: !!organization && !!projectID && !!rotationJobID,
    refetchInterval: (query) => query.state.data?.status === "running" ? 15_000 : false,
  });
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

  async function startProjectKeyRotation() {
    if (!organization || !projectID) return;
    if (!window.confirm("Start project key rotation? Confirm that you have a verified database backup and access to the configured root-key recovery copy. The active key changes immediately; historical DEKs are rewrapped in the background and previous keys are retained.")) return;
    setRotationBusy(true);
    setRotationError(null);
    try {
      const job = await request<KeyRotationJob>(`${projectPath(organization.id, projectID)}/key-rotations`, "POST");
      setRotationJobID(job.id);
      await client.invalidateQueries({ queryKey: ["keys", organization.id] });
    } catch (error) {
      setRotationError(error);
    } finally {
      setRotationBusy(false);
    }
  }

  if (!organization) return <div className="rounded-2xl border border-dashed border-line-strong p-7 text-sm text-muted">Select an organization to view its key metadata and audit events.</div>;

  return (
    <section className="grid gap-6">
      <header><p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-accent-text">ANUBIS · Security</p><h2 className="mt-2 text-2xl font-semibold text-text">Keys and audit</h2><p className="mt-2 text-sm text-muted">This view contains key references and audit metadata only. Key bytes and secret values are never included.</p></header>
      <section className="rounded-2xl border border-line bg-surface p-5" aria-labelledby="rotation-title">
        <h3 className="font-semibold text-text" id="rotation-title">Project encryption key rotation</h3>
        <p className="mt-1 text-xs leading-5 text-dim">Creates a new active project key and rewraps historical DEKs in durable batches. Secret ciphertext and secret values are unchanged. Previous key versions remain retained for recovery.</p>
        <div className="mt-4 flex flex-wrap items-end gap-3">
          <label className="grid min-w-56 flex-1 gap-1 text-xs text-muted">Project<select className="rounded-lg border border-line-strong bg-bg px-3 py-2 text-sm text-text" onChange={(event) => { setProjectID(event.target.value); setRotationJobID(""); setRotationError(null); }} value={projectID}><option value="">Select a project</option>{projects.data?.items.map((project) => <option key={project.id} value={project.id}>{project.display_name} · {project.slug}</option>)}</select></label>
          <button className="rounded-lg border border-warn/30 px-3 py-2 text-xs text-warn disabled:opacity-50" disabled={!projectID || rotationBusy} onClick={() => void startProjectKeyRotation()} type="button">{rotationBusy ? "Starting…" : "Rotate project key"}</button>
        </div>
        <ErrorNotice error={projects.error} />
        <ErrorNotice error={rotationError} />
        {rotation.isError && <div><ErrorNotice error={rotation.error} /><button className="mt-2 text-xs text-accent-text" onClick={() => void rotation.refetch()} type="button">Retry status</button></div>}
        {rotation.data && <div className="mt-4 rounded-xl border border-line bg-surface-2 p-4">
          <div className="flex flex-wrap justify-between gap-2 text-xs"><span className="text-text">Rotation {rotation.data.status}</span><span className="font-mono text-dim">{rotation.data.id}</span></div>
          <p className="mt-2 text-xs text-muted">Key v{rotation.data.from_key_version} → v{rotation.data.to_key_version} · {rotation.data.processed} / {rotation.data.total} envelopes</p>
          <progress className="mt-3 h-2 w-full accent-accent-strong" max={Math.max(rotation.data.total, 1)} value={rotation.data.processed} aria-label="Project key rotation progress" />
        </div>}
      </section>
      <div className="grid gap-6 xl:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
        <section className="rounded-2xl border border-line bg-surface p-5" aria-labelledby="key-title">
          <h3 className="font-semibold text-text" id="key-title">Encryption key metadata</h3>
          <p className="mt-1 text-xs text-dim">Wrapped key material is excluded. Rotation status and key versions are recorded in the security audit trail.</p>
          <ErrorNotice error={keys.error} />
          <div className="mt-4 grid gap-3">
            {keys.data?.items.map((key) => <article className="rounded-xl border border-line bg-surface-2 p-3" key={`${key.id}:${key.version}`}>
              <div className="flex flex-wrap items-start justify-between gap-2"><div><h4 className="text-sm font-medium text-text">{key.type === "organization_kek" ? "Organization KEK" : "Project key"} · v{key.version}</h4><p className="mt-1 font-mono text-[10px] text-dim">{key.id}</p></div><span className="rounded-full bg-ok-soft px-2 py-1 text-[9px] uppercase tracking-wider text-ok">{key.status}</span></div>
              <p className="mt-2 text-[10px] text-dim">{key.project_id ? `Project ${key.project_id} · ` : "Organization scope · "}Parent {key.parent_key_id} v{key.parent_key_version}</p>
              <p className="mt-1 text-[10px] text-dim">Created {new Date(key.created_at).toLocaleString()}</p>
            </article>)}
            {keys.data?.items.length === 0 && <p className="py-4 text-xs text-dim">No key metadata is available for this organization.</p>}
          </div>
        </section>

        <section className="rounded-2xl border border-line bg-surface p-5" aria-labelledby="audit-title">
          <h3 className="font-semibold text-text" id="audit-title">Security audit events</h3>
          <p className="mt-1 text-xs text-dim">Durable PostgreSQL audit records, ordered newest first. Reading this list is recorded in the system audit chain.</p>
          <ErrorNotice error={events.error} />
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-xs">
              <thead className="border-b border-line-strong text-[10px] uppercase tracking-wider text-dim"><tr><th className="px-2 py-2">When</th><th className="px-2 py-2">Action</th><th className="px-2 py-2">Actor</th><th className="px-2 py-2">Resource</th><th className="px-2 py-2">Result</th><th className="px-2 py-2">Sequence</th></tr></thead>
              <tbody className="divide-y divide-line">
                {auditItems.map((entry) => <tr key={entry.id}>
                  <td className="whitespace-nowrap px-2 py-3 text-muted">{new Date(entry.occurred_at).toLocaleString()}</td>
                  <td className="px-2 py-3 text-text">{entry.action}</td>
                  <td className="px-2 py-3 text-muted"><span className="block">{entry.actor_type}</span><span className="font-mono text-[9px] text-dim">{entry.actor_id}</span></td>
                  <td className="px-2 py-3 text-muted"><span className="block">{entry.resource_type}</span><span className="font-mono text-[9px] text-dim">{entry.resource_id}</span></td>
                  <td className="px-2 py-3 text-muted">{entry.outcome}</td><td className="px-2 py-3 font-mono text-dim">{entry.sequence}</td>
                </tr>)}
                {auditItems.length === 0 && !events.isLoading && <tr><td className="px-2 py-5 text-dim" colSpan={6}>No audit events found.</td></tr>}
              </tbody>
            </table>
          </div>
          {events.hasNextPage && <button className="mt-4 rounded-lg border border-line-strong px-3 py-2 text-xs text-text disabled:opacity-50" disabled={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()} type="button">{events.isFetchingNextPage ? "Loading…" : "Load older events"}</button>}
          {events.isError && <button className="ml-2 mt-4 text-xs text-accent-text" onClick={() => void events.refetch()} type="button">Retry</button>}
        </section>
      </div>
    </section>
  );
}
