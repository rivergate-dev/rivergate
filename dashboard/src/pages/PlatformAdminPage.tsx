import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { APIError, API_ORIGIN, formValues, request, type Identity } from "../lib/api";

type Provider = { issuer: string; client_id: string; redirect_url: string };
type ProviderResponse = { configured: boolean; provider?: Provider };

function Failure({ error }: { error: unknown }) {
  if (!error) return null;
  return <p className="mt-3 rounded-lg border border-rose-400/20 bg-rose-400/5 px-3 py-2 text-sm text-rose-200" role="alert">{error instanceof APIError ? error.message : "Rivergate could not complete the request."}</p>;
}

export function PlatformAdminPage() {
  const client = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [targetPrincipal, setTargetPrincipal] = useState("");
  const provider = useQuery({ queryKey: ["oidc-provider"], queryFn: () => request<ProviderResponse>("/auth/oidc/provider") });
  const identities = useQuery({ queryKey: ["identities"], queryFn: () => request<{ items: Identity[] }>("/auth/identities") });

  async function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = formValues(form);
    setBusy(true);
    setError(null);
    try {
      await request("/auth/oidc/provider", "PUT", values);
      const secretInput = form.elements.namedItem("client_secret");
      if (secretInput instanceof HTMLInputElement) secretInput.value = "";
      await client.invalidateQueries({ queryKey: ["oidc-provider"] });
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  }

  async function grantSystemAdmin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await request(`/auth/identities/${encodeURIComponent(targetPrincipal)}/system-admin`, "POST");
      setTargetPrincipal("");
      await client.invalidateQueries({ queryKey: ["identities"] });
      await client.invalidateQueries({ queryKey: ["session"] });
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  }

  async function setIdentityStatus(identity: Identity, status: "active" | "disabled") {
    setBusy(true);
    setError(null);
    try {
      await request(`/auth/identities/${encodeURIComponent(identity.principal_id)}/status`, "PUT", { status });
      await client.invalidateQueries({ queryKey: ["identities"] });
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="grid gap-6">
      <header><p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">Rivergate · Platform administration</p><h2 className="mt-2 text-2xl font-semibold text-white">Human identity and sign-in</h2><p className="mt-2 text-sm text-slate-400">Rivergate delegates passwords, MFA, and identity lifecycle to your OIDC provider. Rivergate controls platform roles and tenant access.</p></header>
      <Failure error={error} />
      <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="oidc-config-title">
        <div className="flex flex-wrap items-start justify-between gap-3"><div><h3 className="font-semibold text-white" id="oidc-config-title">OIDC provider</h3><p className="mt-1 text-xs text-slate-500">The client secret is encrypted when saved and is never returned to the dashboard.</p></div><span className="rounded-full border border-white/10 px-3 py-1 text-[10px] uppercase tracking-wider text-slate-400">{provider.data?.configured ? "Configured" : "Not configured"}</span></div>
        <Failure error={provider.error} />
        {provider.data?.configured && provider.data.provider && <dl className="mt-4 grid gap-3 rounded-xl bg-black/10 p-4 text-xs sm:grid-cols-3"><div><dt className="text-slate-500">Issuer</dt><dd className="mt-1 break-all text-slate-200">{provider.data.provider.issuer}</dd></div><div><dt className="text-slate-500">Client ID</dt><dd className="mt-1 break-all text-slate-200">{provider.data.provider.client_id}</dd></div><div><dt className="text-slate-500">Callback URL</dt><dd className="mt-1 break-all text-slate-200">{provider.data.provider.redirect_url}</dd></div></dl>}
        <form className="mt-5 grid gap-3 md:grid-cols-2" key={provider.data?.configured ? provider.data.provider?.issuer ?? "configured" : "unconfigured"} onSubmit={configure}>
          <label className="grid gap-1 text-xs text-slate-400">Issuer URL<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" defaultValue={provider.data?.provider?.issuer ?? ""} name="issuer" placeholder="http://127.0.0.1:8082/realms/rivergate" required /></label>
          <label className="grid gap-1 text-xs text-slate-400">Client ID<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" defaultValue={provider.data?.provider?.client_id ?? ""} name="client_id" required /></label>
          <label className="grid gap-1 text-xs text-slate-400">Client secret<input autoComplete="new-password" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" name="client_secret" required type="password" /></label>
          <label className="grid gap-1 text-xs text-slate-400">Exact callback URL<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2.5 text-sm text-white" defaultValue={`${API_ORIGIN}/auth/oidc/callback`} name="redirect_url" required /></label>
          <p className="text-[11px] leading-5 text-slate-500 md:col-span-2">The OIDC provider must allow this exact callback URL. Use the same hostname in the browser, callback URL, and Rivergate dashboard configuration.</p>
          <button className="w-fit rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50 md:col-span-2" disabled={busy} type="submit">{busy ? "Validating and saving…" : provider.data?.configured ? "Validate and update provider" : "Validate and configure provider"}</button>
        </form>
      </section>

      <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5" aria-labelledby="identity-title">
        <div><h3 className="font-semibold text-white" id="identity-title">Rivergate identities</h3><p className="mt-1 text-xs text-slate-500">OIDC identities appear after first sign-in. Grant system-admin role only to a verified identity.</p></div>
        <form className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto]" onSubmit={grantSystemAdmin}>
          <label className="grid gap-1 text-xs text-slate-400">Verified principal ID<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" onChange={(event) => setTargetPrincipal(event.target.value)} required value={targetPrincipal} /></label>
          <button className="self-end rounded-lg border border-cyan-200/20 px-3 py-2 text-xs text-cyan-100 disabled:opacity-50" disabled={busy} type="submit">Grant system admin</button>
        </form>
        <Failure error={identities.error} />
        <div className="mt-5 divide-y divide-white/6">
          {identities.data?.items.map((identity) => <div className="flex flex-wrap items-center justify-between gap-3 py-3" key={identity.principal_id}>
            <div className="min-w-0"><p className="text-sm text-slate-200">{identity.name || identity.email || "OIDC identity"}</p><p className="mt-1 break-all font-mono text-[10px] text-slate-500">{identity.principal_id} · {identity.issuer} · {identity.subject}</p></div>
            <div className="flex items-center gap-3"><span className="text-[10px] uppercase tracking-wider text-slate-400">{identity.status}{identity.system_admin ? " · system admin" : ""}</span>{identity.issuer !== "rivergate-local" && <button className="text-xs text-rose-300 disabled:opacity-50" disabled={busy} onClick={() => void setIdentityStatus(identity, identity.status === "active" ? "disabled" : "active")} type="button">{identity.status === "active" ? "Disable" : "Enable"}</button>}</div>
          </div>)}
          {identities.data?.items.length === 0 && <p className="py-4 text-xs text-slate-500">No identities have signed in yet.</p>}
        </div>
      </section>
      <aside className="rounded-xl border border-amber-300/15 bg-amber-300/[0.04] p-4 text-xs leading-5 text-amber-100/80">Local password recovery is activated out of band with the recovery-admin command. This screen cannot enable recovery. It defaults to 15 minutes, with a one-hour maximum.</aside>
    </section>
  );
}
