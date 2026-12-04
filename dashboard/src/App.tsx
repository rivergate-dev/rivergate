import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { AccessPage } from "./pages/AccessPage";
import { LoginPage, PasswordChangePage } from "./pages/AuthPages";
import { PlatformAdminPage } from "./pages/PlatformAdminPage";
import { ObservabilityPage } from "./pages/ObservabilityPage";
import { SecurityPage } from "./pages/SecurityPage";
import { EmptyPanel, SecretsWorkspace } from "./pages/SecretsWorkspace";
import { APIError, formValues, getSession, orgPath, request, type Organization, type Session } from "./lib/api";

type View = "overview" | "secrets" | "access" | "security" | "platform" | "thoth";

function FullPageMessage({ title, detail, onRetry }: { title: string; detail: string; onRetry?: () => void }) {
  return <main className="grid min-h-screen place-items-center bg-[#080d19] px-5 text-slate-100"><section className="max-w-lg rounded-2xl border border-white/10 bg-[#0d1423] p-7"><h1 className="text-lg font-semibold text-white">{title}</h1><p className="mt-2 text-sm leading-6 text-slate-400">{detail}</p>{onRetry && <button className="mt-5 rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-200" onClick={onRetry} type="button">Retry</button>}</section></main>;
}

export default function App() {
  const client = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: getSession, retry: false, refetchOnWindowFocus: true });
  useEffect(() => {
    if (session.data !== null) return;
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" && query.queryKey[0] !== "oidc-status" });
  }, [client, session.data]);
  if (session.isPending) return <FullPageMessage title="Connecting to Rivergate" detail="Checking the current browser session." />;
  if (session.isError) return <FullPageMessage title="Rivergate is unavailable" detail={session.error instanceof APIError ? session.error.message : "The session could not be checked. Verify the API connection and try again."} onRetry={() => void session.refetch()} />;
  if (!session.data) return <LoginPage onSignedIn={() => void client.invalidateQueries({ queryKey: ["session"] })} />;
  if (session.data.password_change_required) return <PasswordChangePage onComplete={() => void client.invalidateQueries({ queryKey: ["session"] })} />;
  return <Dashboard session={session.data} onSignedOut={() => void client.invalidateQueries({ queryKey: ["session"] })} />;
}

function Dashboard({ session, onSignedOut }: { session: Session; onSignedOut: () => void }) {
  const client = useQueryClient();
  const [view, setView] = useState<View>("overview");
  const [organizationID, setOrganizationID] = useState("");
  const [signOutError, setSignOutError] = useState("");
  const organizations = useQuery({ queryKey: ["organizations"], queryFn: () => request<{ items: Organization[] }>("/api/v1/organizations") });
  const organization = organizations.data?.items.find((item) => item.id === organizationID) ?? organizations.data?.items[0] ?? null;
  const health = useQuery({
    queryKey: ["readiness"],
    queryFn: () => request<{ status: string }>("/health/ready"),
    refetchInterval: 15_000,
    retry: false,
  });

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = formValues(form);
    const created = await request<Organization>("/api/v1/organizations", "POST", values);
    form.reset();
    setOrganizationID(created.id);
    await client.invalidateQueries({ queryKey: ["organizations"] });
  }

  async function signOut() {
    setSignOutError("");
    try {
      await request<void>("/auth/logout", "POST");
      client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" && query.queryKey[0] !== "oidc-status" });
      onSignedOut();
    } catch (error) {
      setSignOutError(error instanceof APIError ? error.message : "Sign-out could not be completed.");
    }
  }

  const navigation: Array<{ id: View; label: string; group: string }> = [
    { id: "overview", label: "Overview", group: "Rivergate" },
    { id: "secrets", label: "ANUBIS · Secrets Engine", group: "Product" },
    { id: "access", label: "Access control", group: "Product" },
    { id: "security", label: "Keys and audit", group: "Product" },
    ...(session.system_admin ? [
      { id: "platform" as const, label: "Platform administration", group: "Administration" },
      { id: "thoth" as const, label: "THOTH · Observability", group: "Administration" },
    ] : []),
  ];

  return (
    <div className="min-h-screen bg-[#080d19] text-slate-100 lg:grid lg:grid-cols-[260px_minmax(0,1fr)]">
      <aside className="border-b border-white/10 bg-[#0b1221] px-5 py-5 lg:flex lg:min-h-screen lg:flex-col lg:border-b-0 lg:border-r lg:px-4 lg:py-6">
        <Link className="flex items-center gap-3 px-2" to="/" aria-label="Rivergate home">
          <span className="grid size-10 place-items-center rounded-xl bg-cyan-300 text-sm font-black tracking-tight text-slate-950">RG</span>
          <span><span className="block text-sm font-bold tracking-[0.18em] text-white">RIVERGATE</span><span className="mt-0.5 block text-[11px] text-slate-500">Secrets control plane</span></span>
        </Link>
        <div className="mt-8"><p className="px-3 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Workspace</p>
          <nav aria-label="Main navigation" className="mt-3 grid gap-1">
            {navigation.map((item) => <div key={item.id}>
              {navigation.findIndex((entry) => entry.group === item.group) === navigation.indexOf(item) && <p className="mb-1 mt-4 px-3 text-[9px] uppercase tracking-[0.18em] text-slate-600">{item.group}</p>}
              <button aria-current={view === item.id ? "page" : undefined} className={`w-full rounded-xl px-3 py-2.5 text-left text-xs font-medium transition ${view === item.id ? "bg-white/[0.08] text-white ring-1 ring-inset ring-white/10" : "text-slate-400 hover:bg-white/[0.04] hover:text-white"}`} onClick={() => setView(item.id)} type="button">{item.label}</button>
            </div>)}
          </nav>
        </div>
        <div className="mt-7 rounded-xl border border-white/8 bg-white/[0.025] p-3.5 lg:mt-auto">
          <div className="flex items-center justify-between gap-3"><span className="text-xs font-medium text-slate-300">Platform health</span><span className={`size-2 rounded-full ${health.isSuccess ? "bg-emerald-400" : health.isPending ? "bg-amber-300" : "bg-rose-400"}`} /></div>
          <p className="mt-2 text-[11px] leading-5 text-slate-500" role="status" aria-live="polite">{health.isSuccess ? "API, PostgreSQL, and Redis are ready" : health.isPending ? "Checking services" : "API or a required service is unavailable"}</p>
        </div>
        <p className="mt-5 px-2 text-[10px] text-slate-600">RIVERGATE · ANUBIS + THOTH</p>
      </aside>

      <div className="min-w-0">
        <header className="flex min-h-[76px] flex-wrap items-center justify-between gap-3 border-b border-white/8 px-6 py-3 sm:px-9">
          <div><p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Rivergate workspace</p><h1 className="mt-1 text-sm font-semibold text-slate-100">{navigation.find((item) => item.id === view)?.label}</h1></div>
          <div className="flex flex-wrap items-center gap-3">
            {(view === "overview" || view === "secrets" || view === "access" || view === "security") && <label className="text-xs text-slate-400"><span className="sr-only">Organization</span><select aria-label="Organization" className="max-w-56 rounded-lg border border-white/10 bg-[#0d1423] px-3 py-2 text-xs text-slate-200" onChange={(event) => setOrganizationID(event.target.value)} value={organization?.id ?? ""}><option value="">Select organization</option>{organizations.data?.items.map((item) => <option key={item.id} value={item.id}>{item.display_name}</option>)}</select></label>}
            <span className="max-w-48 truncate text-xs text-slate-400">{session.name || session.email || session.principal_id}</span>
            <button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300 hover:bg-white/5" onClick={() => void signOut()} type="button">Sign out</button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl px-5 py-7 sm:px-8 sm:py-9">
          {signOutError && <p className="mb-4 rounded-lg border border-rose-400/20 bg-rose-400/5 p-3 text-sm text-rose-200" role="alert">{signOutError}</p>}
          {organizations.error && view !== "overview" && <p className="mb-4 rounded-lg border border-rose-400/20 bg-rose-400/5 p-3 text-sm text-rose-200" role="alert">{organizations.error instanceof APIError ? organizations.error.message : "Organizations could not be loaded."}</p>}
          {view === "overview" && <Overview session={session} organization={organization} organizations={organizations.data?.items ?? []} organizationsError={organizations.error} readiness={health.isSuccess} onCreateOrganization={createOrganization} />}
          {view === "secrets" && <SecretsWorkspace key={organization?.id ?? "none"} organization={organization} />}
          {view === "access" && <AccessPage key={organization?.id ?? "none"} organization={organization} />}
          {view === "security" && <SecurityPage key={organization?.id ?? "none"} organization={organization} />}
          {view === "platform" && (session.system_admin ? <PlatformAdminPage /> : <EmptyPanel title="Platform administrator access required" detail="This area is available only to explicitly granted system administrators." />)}
          {view === "thoth" && (session.system_admin ? <ObservabilityPage /> : <EmptyPanel title="Platform administrator access required" detail="Operational telemetry is available only to explicitly granted system administrators." />)}
        </main>
        <footer className="border-t border-white/8 px-6 py-5 text-center text-[10px] text-slate-600">RIVERGATE · ANUBIS Secrets Engine · THOTH health</footer>
      </div>
    </div>
  );
}

function Overview({
  session,
  organization,
  organizations,
  organizationsError,
  readiness,
  onCreateOrganization,
}: {
  session: Session;
  organization: Organization | null;
  organizations: Organization[];
  organizationsError: unknown;
  readiness: boolean;
  onCreateOrganization: (event: FormEvent<HTMLFormElement>) => Promise<void>;
}) {
  const [createError, setCreateError] = useState("");
  const [creating, setCreating] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    setCreating(true);
    setCreateError("");
    try { await onCreateOrganization(event); } catch (cause) { setCreateError(cause instanceof APIError ? cause.message : "The organization could not be created."); } finally { setCreating(false); }
  }

  return (
    <section className="grid gap-7">
      <div className="rounded-3xl border border-white/8 bg-[radial-gradient(ellipse_at_top_left,_var(--tw-gradient-stops))] from-cyan-400/[0.11] via-[#101a2c] to-[#0d1423] p-7 sm:p-10">
        <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-cyan-200">Rivergate system overview</p>
        <h2 className="mt-4 text-3xl font-semibold leading-tight tracking-tight text-white sm:text-4xl">Welcome{session.name ? `, ${session.name}` : ""}.</h2>
        <p className="mt-4 max-w-3xl text-sm leading-7 text-slate-300">Manage tenant-scoped secrets through ANUBIS. This overview uses live readiness and organization data; it does not display synthetic metrics.</p>
      </div>
      <div className="grid gap-4 md:grid-cols-3">
        <StatusCard title="Rivergate API" value={readiness ? "Ready" : "Unavailable"} detail="Live readiness endpoint" healthy={readiness} />
        <StatusCard title="Organizations" value={organizationsError ? "Unavailable" : String(organizations.length)} detail="Organizations available to this identity" healthy={!organizationsError} />
        <StatusCard title="THOTH" value="Telemetry active" detail="Live API health and request measurements are available to system administrators." healthy={readiness} />
      </div>
      {organizations.length === 0 && !organizationsError && <div className="rounded-2xl border border-white/8 bg-[#0d1423] p-5"><h3 className="font-semibold text-white">No organization access</h3><p className="mt-2 text-sm text-slate-400">An organization owner must grant your identity membership. System administrators can create a tenant below.</p></div>}
      {session.system_admin && <form className="grid gap-3 rounded-2xl border border-white/8 bg-[#0d1423] p-5 sm:grid-cols-3" onSubmit={submit}>
        <div className="sm:col-span-3"><h3 className="font-semibold text-white">{organizations.length === 0 ? "Create the first organization" : "Create organization"}</h3><p className="mt-1 text-xs text-slate-500">Creating a tenant also provisions its organization key and grants you owner access.</p></div>
        <label className="grid gap-1 text-xs text-slate-400">Slug<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" name="slug" pattern="[a-z][a-z0-9-]{0,62}" required /></label>
        <label className="grid gap-1 text-xs text-slate-400">Display name<input autoComplete="off" className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" name="display_name" required /></label>
        <button className="self-end rounded-lg bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 disabled:opacity-50" disabled={creating} type="submit">{creating ? "Creating…" : "Create organization"}</button>
        {createError && <p className="text-sm text-rose-200 sm:col-span-3" role="alert">{createError}</p>}
      </form>}
      {organization && <OrganizationDetails organization={organization} />}
      {Boolean(organizationsError) && <p className="rounded-lg border border-rose-400/20 bg-rose-400/5 p-3 text-sm text-rose-200" role="alert">{organizationsError instanceof APIError ? organizationsError.message : "Organizations could not be loaded."}</p>}
    </section>
  );
}

function OrganizationDetails({ organization }: { organization: Organization }) {
  const client = useQueryClient();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function update(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const displayName = formValues(form).display_name ?? "";
    setBusy(true);
    setError("");
    try {
      await request(`${orgPath(organization.id)}`, "PUT", { display_name: displayName });
      await client.invalidateQueries({ queryKey: ["organizations"] });
    } catch (cause) {
      setError(cause instanceof APIError ? cause.message : "Organization could not be updated.");
    } finally {
      setBusy(false);
    }
  }
  return <section className="rounded-2xl border border-white/8 bg-[#0d1423] p-5"><p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">Selected organization</p><p className="mt-1 font-mono text-xs text-slate-500">{organization.slug} · {organization.id}</p><form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={update}><label className="grid min-w-64 flex-1 gap-1 text-xs text-slate-400">Display name<input className="rounded-lg border border-white/10 bg-[#080d19] px-3 py-2 text-sm text-white" defaultValue={organization.display_name} key={organization.id + organization.display_name} name="display_name" required /></label><button className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-200 disabled:opacity-50" disabled={busy} type="submit">{busy ? "Saving…" : "Update name"}</button></form>{error && <p className="mt-3 text-sm text-rose-200" role="alert">{error}</p>}</section>;
}

function StatusCard({ title, value, detail, healthy }: { title: string; value: string; detail: string; healthy: boolean }) {
  return <article className="rounded-2xl border border-white/8 bg-[#0d1423] p-5"><div className="flex items-center justify-between gap-3"><h3 className="text-sm font-medium text-slate-300">{title}</h3><span className={`size-2 rounded-full ${healthy ? "bg-emerald-400" : "bg-slate-500"}`} /></div><p className="mt-4 text-2xl font-semibold text-white">{value}</p><p className="mt-2 text-xs leading-5 text-slate-500">{detail}</p></article>;
}
