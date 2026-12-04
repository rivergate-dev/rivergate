import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, orgPath, request, type Member, type Organization, type Policy } from "../lib/api";

function Failure({ error }: { error: unknown }) {
  if (!error) return null;
  return <p className="mt-3 text-sm text-rose-200" role="alert">{error instanceof APIError ? error.message : "The request could not be completed."}</p>;
}

export function AccessPage({ organization }: { organization: Organization | null }) {
  const client = useQueryClient();
  const [principal, setPrincipal] = useState("");
  const [memberRole, setMemberRole] = useState("developer");
  const [scopeType, setScopeType] = useState("project");
  const [scopeID, setScopeID] = useState("");
  const [policyPrincipal, setPolicyPrincipal] = useState("");
  const [policyRole, setPolicyRole] = useState("secret_reader");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const members = useQuery({
    queryKey: ["members", organization?.id],
    queryFn: () => request<{ items: Member[] }>(`${orgPath(organization!.id)}/members`),
    enabled: !!organization,
  });
  const policies = useQuery({
    queryKey: ["policies", organization?.id, scopeType, scopeID],
    queryFn: () => request<{ items: Policy[] }>(`${orgPath(organization!.id)}/policies?scope_type=${encodeURIComponent(scopeType)}&scope_id=${encodeURIComponent(scopeID)}`),
    enabled: !!organization && !!scopeID,
  });

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try { await action(); } catch (cause) { setError(cause); } finally { setBusy(false); }
  }

  async function grantMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!organization) return;
    await run(async () => {
      await request(`${orgPath(organization.id)}/members`, "POST", { principal_id: principal.trim(), role: memberRole });
      setPrincipal("");
      await client.invalidateQueries({ queryKey: ["members", organization.id] });
    });
  }

  async function revokeMember(item: Member) {
    if (!organization || !window.confirm(`Remove ${item.display_name || item.principal_id} from this organization?`)) return;
    await run(async () => {
      await request(`${orgPath(organization.id)}/members/${encodeURIComponent(item.principal_id)}`, "DELETE");
      await client.invalidateQueries({ queryKey: ["members", organization.id] });
    });
  }

  async function grantPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!organization) return;
    await run(async () => {
      await request(`${orgPath(organization.id)}/policies`, "POST", {
        principal_id: policyPrincipal.trim(), scope_type: scopeType, scope_id: scopeID.trim(), role: policyRole,
      });
      setPolicyPrincipal("");
      await client.invalidateQueries({ queryKey: ["policies", organization.id, scopeType, scopeID] });
    });
  }

  async function revokePolicy(item: Policy) {
    if (!organization || !window.confirm(`Revoke the ${item.role} binding for ${item.principal_id}?`)) return;
    await run(async () => {
      await request(`${orgPath(organization.id)}/policies/${encodeURIComponent(item.id)}`, "DELETE");
      await client.invalidateQueries({ queryKey: ["policies", organization.id, scopeType, scopeID] });
    });
  }

  if (!organization) return <section className="rounded-2xl border border-dashed border-white/12 p-7 text-sm text-slate-400">Select an organization to view memberships and scoped access policies.</section>;

  return (
    <section className="grid gap-6">
      <header><p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">ANUBIS · Authorization</p><h2 className="mt-2 text-2xl font-semibold text-white">Access control</h2><p className="mt-2 text-sm text-slate-400">Rivergate enforces organization membership and scoped roles on every API request.</p></header>
      <Failure error={error} />
      <div className="grid gap-6 xl:grid-cols-2">
        <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="members-title">
          <h3 className="font-semibold text-white" id="members-title">Organization members</h3>
          <p className="mt-1 text-xs text-slate-500">Add an identity by its exact Rivergate principal ID. The person must sign in through OIDC at least once first.</p>
          <form className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto_auto]" onSubmit={grantMember}>
            <label className="grid gap-1 text-xs text-slate-400">Principal ID<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setPrincipal(event.target.value)} required value={principal} /></label>
            <label className="grid gap-1 text-xs text-slate-400">Role<select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setMemberRole(event.target.value)} value={memberRole}>{["owner", "admin", "developer", "secret_reader", "auditor", "operator"].map((role) => <option key={role}>{role}</option>)}</select></label>
            <button className="self-end rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={busy} type="submit">Grant membership</button>
          </form>
          {members.error && <Failure error={members.error} />}
          <div className="mt-5 divide-y divide-white/6">
            {members.data?.items.map((item) => <div className="flex flex-wrap items-center justify-between gap-3 py-3" key={item.principal_id}>
              <div><p className="text-sm text-slate-200">{item.display_name || item.email || item.principal_id}</p><p className="mt-1 font-mono text-[10px] text-slate-500">{item.principal_id} · {item.role} · {item.status}</p></div>
              {item.status === "active" && <button className="text-xs text-rose-300" onClick={() => void revokeMember(item)} type="button">Remove</button>}
            </div>)}
            {members.data?.items.length === 0 && <p className="py-5 text-xs text-slate-500">No memberships found.</p>}
          </div>
        </section>

        <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="policies-title">
          <h3 className="font-semibold text-white" id="policies-title">Scoped policy bindings</h3>
          <p className="mt-1 text-xs text-slate-500">Choose a resource scope and view or change explicit role bindings.</p>
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <label className="grid gap-1 text-xs text-slate-400">Scope type<select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setScopeType(event.target.value)} value={scopeType}>{["project", "environment", "secret"].map((type) => <option key={type}>{type}</option>)}</select></label>
            <label className="grid gap-1 text-xs text-slate-400">Scope ID<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setScopeID(event.target.value)} placeholder="Resource ID" value={scopeID} /></label>
          </div>
          <form className="mt-3 grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto_auto]" onSubmit={grantPolicy}>
            <label className="grid gap-1 text-xs text-slate-400">Principal ID<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setPolicyPrincipal(event.target.value)} required value={policyPrincipal} /></label>
            <label className="grid gap-1 text-xs text-slate-400">Role<select className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setPolicyRole(event.target.value)} value={policyRole}>{["owner", "admin", "developer", "secret_reader", "auditor", "operator"].map((role) => <option key={role}>{role}</option>)}</select></label>
            <button className="self-end rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={busy || !scopeID.trim()} type="submit">Grant policy</button>
          </form>
          <Failure error={policies.error} />
          <div className="mt-5 divide-y divide-white/6">
            {policies.data?.items.map((item) => <div className="flex flex-wrap items-center justify-between gap-3 py-3" key={item.id}>
              <div><p className="text-sm text-slate-200">{item.role} · {item.status}</p><p className="mt-1 font-mono text-[10px] text-slate-500">{item.principal_id} · {item.scope_type}:{item.scope_id}</p></div>
              {item.status === "active" && <button className="text-xs text-rose-300" onClick={() => void revokePolicy(item)} type="button">Revoke</button>}
            </div>)}
            {scopeID && policies.data?.items.length === 0 && <p className="py-5 text-xs text-slate-500">No bindings for this scope.</p>}
          </div>
        </section>
      </div>
    </section>
  );
}
