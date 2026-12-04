import { useEffect, useState, type FormEvent } from "react";
import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  APIError,
  environmentPath,
  formValues,
  orgPath,
  projectPath,
  request,
  secretPath,
  type Environment,
  type Organization,
  type Project,
  type Secret,
  type Version,
} from "../lib/api";

function ErrorText({ error }: { error: unknown }) {
  if (!error) return null;
  const message = error instanceof APIError ? error.message : "Rivergate could not complete the request.";
  return <p className="rounded-lg border border-rose-400/20 bg-rose-400/5 px-3 py-2 text-sm text-rose-200" role="alert">{message}</p>;
}

function localDateTime(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

function NewResourceForm({
  title,
  fields,
  onSubmit,
}: {
  title: string;
  fields: Array<{ key: string; label: string; required?: boolean; pattern?: string }>;
  onSubmit: (values: Record<string, string>) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError(null);
    const values = formValues(form);
    try {
      await onSubmit(values);
      form.reset();
      setOpen(false);
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-xl border border-white/8 bg-black/10 p-4">
      {!open ? <button className="text-sm font-semibold text-cyan-200 hover:text-cyan-100" onClick={() => setOpen(true)} type="button">+ {title}</button> : (
        <form className="grid gap-3" onSubmit={submit}>
          <h3 className="text-sm font-semibold text-white">{title}</h3>
          {fields.map((field) => (
            <label className="grid gap-1 text-xs text-slate-400" key={field.key}>
              {field.label}
              <input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white outline-none focus:border-cyan-200/50" name={field.key} pattern={field.pattern} required={field.required !== false} />
            </label>
          ))}
          <ErrorText error={error} />
          <div className="flex gap-2">
            <button className="rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={busy} type="submit">{busy ? "Saving…" : "Save"}</button>
            <button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300" onClick={() => { setOpen(false); setError(null); }} type="button">Cancel</button>
          </div>
        </form>
      )}
    </div>
  );
}

function ResourceEditor({
  title,
  fields,
  onSave,
  onDelete,
}: {
  title: string;
  fields: Array<{ key: string; label: string; value: string }>;
  onSave: (values: Record<string, string>) => Promise<void>;
  onDelete?: () => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = formValues(form);
    setBusy(true);
    setError(null);
    try { await onSave(values); setEditing(false); } catch (cause) { setError(cause); } finally { setBusy(false); }
  }
  async function remove() {
    if (!onDelete || !window.confirm(`Delete this ${title.toLowerCase()}?`)) return;
    setBusy(true);
    setError(null);
    try { await onDelete(); } catch (cause) { setError(cause); } finally { setBusy(false); }
  }
  return <div className="mt-3 rounded-xl border border-white/8 bg-black/10 p-3">
    {!editing ? <div className="flex flex-wrap items-center justify-between gap-3"><span className="text-xs text-slate-400">Manage selected {title.toLowerCase()}</span><div className="flex gap-3"><button className="text-xs text-cyan-200" onClick={() => setEditing(true)} type="button">Edit</button>{onDelete && <button className="text-xs text-rose-300" disabled={busy} onClick={() => void remove()} type="button">Delete</button>}</div></div> : <form className="grid gap-3 sm:grid-cols-2" onSubmit={save}>
      {fields.map((field) => <label className="grid gap-1 text-xs text-slate-400" key={field.key}>{field.label}<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={field.value} name={field.key} required={field.key === "display_name"} /></label>)}
      <ErrorText error={error} /><div className="flex gap-2 sm:col-span-2"><button className="rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={busy} type="submit">{busy ? "Saving…" : "Save changes"}</button><button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300" onClick={() => setEditing(false)} type="button">Cancel</button></div>
    </form>}
    {!editing && <ErrorText error={error} />}
  </div>;
}

export function SecretsWorkspace({ organization }: { organization: Organization | null }) {
  const client = useQueryClient();
  const [projectID, setProjectID] = useState("");
  const [environmentID, setEnvironmentID] = useState("");
  const [selectedSecretID, setSelectedSecretID] = useState("");
  const [revealed, setRevealed] = useState<{ value: string; organizationID: string; projectID: string; environmentID: string; secretID: string; version: number } | null>(null);
  const [secretError, setSecretError] = useState<unknown>(null);
  const [secretBusy, setSecretBusy] = useState(false);
  const [editing, setEditing] = useState(false);

  const projects = useQuery({
    queryKey: ["projects", organization?.id],
    queryFn: () => request<{ items: Project[] }>(`${orgPath(organization!.id)}/projects`),
    enabled: !!organization,
  });
  const project = projects.data?.items.find((item) => item.id === projectID) ?? null;
  const environments = useQuery({
    queryKey: ["environments", organization?.id, projectID],
    queryFn: () => request<{ items: Environment[] }>(`${projectPath(organization!.id, projectID)}/environments`),
    enabled: !!organization && !!projectID,
  });
  const environment = environments.data?.items.find((item) => item.id === environmentID) ?? null;
  const secrets = useInfiniteQuery({
    queryKey: ["secrets", organization?.id, projectID, environmentID],
    initialPageParam: "",
    queryFn: ({ pageParam }) => request<{ items: Secret[]; next_cursor: string }>(`${environmentPath(organization!.id, projectID, environmentID)}/secrets?limit=50${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    getNextPageParam: (lastPage) => lastPage.next_cursor || undefined,
    enabled: !!organization && !!projectID && !!environmentID,
  });
  const secretItems = secrets.data?.pages.flatMap((page) => page.items) ?? [];
  const selectedSecret = secretItems.find((item) => item.id === selectedSecretID) ?? null;
  const currentReveal = revealed && revealed.organizationID === organization?.id && revealed.projectID === projectID && revealed.environmentID === environmentID && revealed.secretID === selectedSecretID ? revealed : null;
  const versions = useQuery({
    queryKey: ["secret-versions", organization?.id, projectID, environmentID, selectedSecretID],
    queryFn: () => request<{ items: Version[] }>(`${secretPath(organization!.id, projectID, environmentID, selectedSecretID)}/versions?limit=50`),
    enabled: !!organization && !!projectID && !!environmentID && !!selectedSecretID,
  });

  useEffect(() => {
    if (revealed === null) return;
    const timeout = window.setTimeout(() => {
      setRevealed(null);
    }, 30_000);
    return () => window.clearTimeout(timeout);
  }, [revealed]);

  async function refresh(keys: string[][]) {
    await Promise.all(keys.map((queryKey) => client.invalidateQueries({ queryKey })));
  }

  async function revealValue() {
    if (!organization || !selectedSecret) return;
    setSecretError(null);
    try {
      const result = await request<{ value: string }>(`${secretPath(organization.id, projectID, environmentID, selectedSecret.id)}/value`);
      setRevealed({ value: result.value, organizationID: organization.id, projectID, environmentID, secretID: selectedSecret.id, version: selectedSecret.version });
    } catch (cause) {
      setSecretError(cause);
    }
  }

  async function submitSecret(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!organization || !environment) return;
    const form = event.currentTarget;
    setSecretBusy(true);
    setSecretError(null);
    const fields = new FormData(form);
    const tags = String(fields.get("tags") ?? "").split(",").map((tag) => tag.trim()).filter(Boolean);
    const body = {
      name: String(fields.get("name") ?? ""),
      description: String(fields.get("description") ?? ""),
      type: String(fields.get("type") ?? "generic"),
      tags,
      expires_at: fields.get("expires_at") ? new Date(String(fields.get("expires_at"))).toISOString() : null,
      value: String(fields.get("value") ?? ""),
    };
    try {
      const path = selectedSecret
        ? secretPath(organization.id, projectID, environmentID, selectedSecret.id)
        : `${environmentPath(organization.id, projectID, environmentID)}/secrets`;
      const updated = await request<Secret>(path, selectedSecret ? "PUT" : "POST", body);
      setSelectedSecretID(updated.id);
      setRevealed(null);
      setEditing(false);
      await refresh([["secrets", organization.id, projectID, environmentID], ["secret-versions", organization.id, projectID, environmentID, updated.id]]);
      form.reset();
    } catch (cause) {
      setSecretError(cause);
    } finally {
      setSecretBusy(false);
    }
  }

  async function rollback(version: number) {
    if (!organization || !selectedSecret) return;
    setSecretError(null);
    try {
      await request(secretPath(organization.id, projectID, environmentID, selectedSecret.id) + "/rollback", "POST", { version });
      await refresh([["secrets", organization.id, projectID, environmentID], ["secret-versions", organization.id, projectID, environmentID, selectedSecret.id]]);
      setRevealed(null);
    } catch (cause) {
      setSecretError(cause);
    }
  }

  async function softDelete() {
    if (!organization || !selectedSecret || !window.confirm(`Soft-delete ${selectedSecret.name}? Its encrypted history remains retained.`)) return;
    try {
      await request(secretPath(organization.id, projectID, environmentID, selectedSecret.id), "DELETE");
      setSelectedSecretID("");
      setRevealed(null);
      await client.invalidateQueries({ queryKey: ["secrets", organization.id, projectID, environmentID] });
    } catch (cause) {
      setSecretError(cause);
    }
  }

  if (!organization) return <EmptyPanel title="Choose an organization" detail="Select an organization in the workspace bar to browse its projects and secrets." />;

  return (
    <section className="grid gap-6">
      <header>
        <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">ANUBIS · Secrets Engine</p>
        <h2 className="mt-2 text-2xl font-semibold text-white">Secret workspace</h2>
        <p className="mt-2 text-sm text-slate-400">Values are fetched only when you explicitly reveal them. Rivergate does not cache plaintext in the dashboard query store.</p>
      </header>

      <section className="grid gap-4 rounded-2xl border border-white/8 bg-[#0d1423] p-5 md:grid-cols-3" aria-label="Resource hierarchy">
        <label className="grid gap-2 text-xs text-slate-400">Project
          <select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" onChange={(event) => { setProjectID(event.target.value); setEnvironmentID(""); setSelectedSecretID(""); setRevealed(null); }} value={projectID}>
            <option value="">Select project</option>{projects.data?.items.map((item) => <option key={item.id} value={item.id}>{item.display_name} · {item.slug}</option>)}
          </select>
          <ErrorText error={projects.error} />
        </label>
        <label className="grid gap-2 text-xs text-slate-400">Environment
          <select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" disabled={!projectID} onChange={(event) => { setEnvironmentID(event.target.value); setSelectedSecretID(""); setRevealed(null); }} value={environmentID}>
            <option value="">Select environment</option>{environments.data?.items.map((item) => <option key={item.id} value={item.id}>{item.display_name} · {item.slug}</option>)}
          </select>
          <ErrorText error={environments.error} />
        </label>
        <div className="flex items-end text-xs text-slate-500">{project && environment ? `${project.display_name} / ${environment.display_name}` : "Choose a project and environment."}</div>
        {project && <div className="md:col-span-3"><ResourceEditor key={project.id} title="Project" fields={[{ key: "display_name", label: "Display name", value: project.display_name }, { key: "description", label: "Description", value: project.description }]} onSave={async (values) => {
          await request(projectPath(organization.id, project.id), "PUT", values);
          await client.invalidateQueries({ queryKey: ["projects", organization.id] });
        }} onDelete={async () => {
          await request(projectPath(organization.id, project.id), "DELETE");
          setProjectID("");
          setEnvironmentID("");
          setSelectedSecretID("");
          setRevealed(null);
          await client.invalidateQueries({ queryKey: ["projects", organization.id] });
        }} /></div>}
        {environment && <div className="md:col-span-3"><ResourceEditor key={environment.id} title="Environment" fields={[{ key: "display_name", label: "Display name", value: environment.display_name }]} onSave={async (values) => {
          await request(environmentPath(organization.id, projectID, environment.id), "PUT", values);
          await client.invalidateQueries({ queryKey: ["environments", organization.id, projectID] });
        }} onDelete={async () => {
          await request(environmentPath(organization.id, projectID, environment.id), "DELETE");
          setEnvironmentID("");
          setSelectedSecretID("");
          setRevealed(null);
          await client.invalidateQueries({ queryKey: ["environments", organization.id, projectID] });
        }} /></div>}
      </section>

      {organization && <div className="grid gap-4 md:grid-cols-2">
        <NewResourceForm title="Create project" fields={[{ key: "slug", label: "Project slug", pattern: "[a-z][a-z0-9-]{0,62}" }, { key: "display_name", label: "Display name" }, { key: "description", label: "Description", required: false }]} onSubmit={async (values) => {
          await request(`${orgPath(organization.id)}/projects`, "POST", values);
          await client.invalidateQueries({ queryKey: ["projects", organization.id] });
        }} />
        <NewResourceForm title="Create environment" fields={[{ key: "slug", label: "Environment slug", pattern: "[a-z][a-z0-9-]{0,62}" }, { key: "display_name", label: "Display name" }]} onSubmit={async (values) => {
          if (!project) throw new Error("Choose a project first.");
          await request(`${projectPath(organization.id, project.id)}/environments`, "POST", values);
          await client.invalidateQueries({ queryKey: ["environments", organization.id, project.id] });
        }} />
      </div>}

      {environment && <div className="grid gap-6 xl:grid-cols-[minmax(240px,0.75fr)_minmax(0,1.25fr)]">
        <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="secrets-list-heading">
          <div className="flex items-center justify-between gap-3">
            <h3 className="font-semibold text-white" id="secrets-list-heading">Secrets</h3>
            <button className="text-xs text-cyan-200" onClick={() => { setSelectedSecretID(""); setRevealed(null); setEditing(true); }} type="button">+ New</button>
          </div>
          <ErrorText error={secrets.error} />
          <div className="mt-4 grid gap-1">
            {secretItems.map((item) => (
              <button className={`rounded-lg px-3 py-2.5 text-left ${selectedSecretID === item.id ? "bg-cyan-200/10 text-white" : "text-slate-300 hover:bg-white/5"}`} key={item.id} onClick={() => { setSelectedSecretID(item.id); setRevealed(null); setEditing(false); }} type="button">
                <span className="block text-sm font-medium">{item.name}</span><span className="mt-1 block text-[10px] text-slate-500">Version {item.version} · {item.type}</span>
              </button>
            ))}
            {secretItems.length === 0 && <p className="py-4 text-xs text-slate-500">No secrets in this environment.</p>}
          </div>
          {secrets.hasNextPage && <button className="mt-3 text-xs text-cyan-200 disabled:opacity-50" disabled={secrets.isFetchingNextPage} onClick={() => void secrets.fetchNextPage()} type="button">{secrets.isFetchingNextPage ? "Loading…" : "Load more"}</button>}
        </section>

        <section className="grid content-start gap-5 rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-label="Secret details">
          {(editing || selectedSecret) ? <>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><h3 className="font-semibold text-white">{editing ? (selectedSecret ? "Update secret" : "Create secret") : selectedSecret?.name}</h3>
                {selectedSecret && <p className="mt-1 text-xs text-slate-500">Current version {selectedSecret.version} · updated {new Date(selectedSecret.updated_at).toLocaleString()}</p>}
              </div>
              {selectedSecret && !editing && <div className="flex gap-2"><button className="text-xs text-cyan-200" onClick={() => setEditing(true)} type="button">Edit</button><button className="text-xs text-rose-300" onClick={softDelete} type="button">Delete</button></div>}
            </div>
            {editing ? <form className="grid gap-3" onSubmit={submitSecret}>
              <label className="grid gap-1 text-xs text-slate-400">Name<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={selectedSecret?.name ?? ""} name="name" required /></label>
              <label className="grid gap-1 text-xs text-slate-400">Description<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={selectedSecret?.description ?? ""} name="description" /></label>
              <label className="grid gap-1 text-xs text-slate-400">Type<select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={selectedSecret?.type ?? "generic"} name="type">{["generic", "database", "api_key", "password", "certificate", "json"].map((type) => <option key={type} value={type}>{type}</option>)}</select></label>
              <label className="grid gap-1 text-xs text-slate-400">Tags, comma separated<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={selectedSecret?.tags?.join(", ") ?? ""} name="tags" /></label>
              <label className="grid gap-1 text-xs text-slate-400">Expires at<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={localDateTime(selectedSecret?.expires_at)} name="expires_at" type="datetime-local" /></label>
              <label className="grid gap-1 text-xs text-slate-400">Secret value<textarea autoComplete="off" className="min-h-28 rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" name="value" required spellCheck={false} /></label>
              {selectedSecret && <p className="text-[11px] text-slate-500">Saving creates a new immutable version. The current value is not prefilled.</p>}
              <ErrorText error={secretError} />
              <div className="flex gap-2"><button className="rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={secretBusy} type="submit">{secretBusy ? "Saving…" : "Save version"}</button><button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300" onClick={() => { setEditing(false); setSecretError(null); }} type="button">Cancel</button></div>
            </form> : selectedSecret && <>
              <div className="grid gap-1 text-sm"><p className="text-slate-300">{selectedSecret.description || "No description"}</p><p className="text-xs text-slate-500">Tags: {selectedSecret.tags?.join(", ") || "none"}</p><p className="text-xs text-slate-500">Expires: {selectedSecret.expires_at ? new Date(selectedSecret.expires_at).toLocaleString() : "never"}</p></div>
              <div className="flex flex-wrap gap-2"><button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-200" onClick={revealValue} type="button">Reveal current value</button>{currentReveal && <button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-200" onClick={() => setRevealed(null)} type="button">Hide value</button>}</div>
              {currentReveal && <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-amber-300/20 bg-amber-300/5 p-3 text-sm text-amber-100" aria-label={`Revealed secret version ${currentReveal.version}`}>{currentReveal.value}</pre>}
              <ErrorText error={secretError} />
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Version history</h4>
                <div className="mt-2 grid gap-2">
                  {versions.data?.items.map((version) => (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-black/10 px-3 py-2" key={version.id}>
                      <span className="text-xs text-slate-300">v{version.number} · {new Date(version.created_at).toLocaleString()}</span>
                      <div className="flex gap-3">
                        {version.number !== selectedSecret.version && <>
                          <button className="text-xs text-slate-300" onClick={async () => {
                            if (!organization) return;
                            setSecretError(null);
                            try {
                              const result = await request<{ value: string }>(`${secretPath(organization.id, projectID, environmentID, selectedSecret.id)}/versions/${version.number}`);
                              setRevealed({ value: result.value, organizationID: organization.id, projectID, environmentID, secretID: selectedSecret.id, version: version.number });
                            } catch (cause) { setSecretError(cause); }
                          }} type="button">Reveal</button>
                          <button className="text-xs text-cyan-200" onClick={() => rollback(version.number)} type="button">Roll back</button>
                        </>}
                      </div>
                    </div>
                  ))}
                </div>
                <ErrorText error={versions.error} />
              </div>
            </>}
          </> : <EmptyPanel title="Select a secret" detail="Choose an item to view metadata and version history, or create a new secret." />}
        </section>
      </div>}
    </section>
  );
}

export function EmptyPanel({ title, detail }: { title: string; detail: string }) {
  return <div className="rounded-2xl border border-dashed border-white/12 bg-white/[0.02] p-7"><h3 className="font-medium text-slate-200">{title}</h3><p className="mt-2 text-sm leading-6 text-slate-500">{detail}</p></div>;
}
