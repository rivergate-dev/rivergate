import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, BadgeCheck, FolderKey, History, KeyRound, LayoutDashboard, ShieldCheck, Users, Building2, Boxes, ServerCog } from "lucide-react";
import { AccessPage } from "./pages/AccessPage";
import { LoginPage, PasswordChangePage } from "./pages/AuthPages";
import { PlatformAdminPage } from "./pages/PlatformAdminPage";
import { OsirisPage } from "./pages/OsirisPage";
import { PlatformOperationsPage } from "./pages/PlatformOperationsPage";
import { SecurityPage } from "./pages/SecurityPage";
import { HorusPage } from "./pages/HorusPage";
import { AnubisPage } from "./pages/AnubisPage";
import { AppShell, type NavItem, type Readiness } from "./components/AppShell";
import { Alert, Button, Card, CardHeader, EmptyState, PageHeader, Stat, StatusPill } from "./components/ui";
import { APIError, formValues, getSession, orgPath, request, type AuditEntry, type KeyMetadata, type Organization, type Project, type Session } from "./lib/api";

type View = "overview" | "anubis" | "access" | "security" | "horus" | "osiris" | "platform" | "platform-operations";

function FullPageMessage({ title, detail, onRetry }: { title: string; detail: string; onRetry?: () => void }) {
  return <main className="grid min-h-screen place-items-center bg-bg px-5 text-text"><Card className="max-w-lg p-7"><h1 className="text-lg font-semibold">{title}</h1><p className="mt-2 text-sm leading-6 text-muted">{detail}</p>{onRetry && <Button className="mt-5" onClick={onRetry}>Retry</Button>}</Card></main>;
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

  const navigation: NavItem<View>[] = [
    { id: "overview", label: "Overview", group: "Rivergate", icon: LayoutDashboard },
    { id: "anubis", label: "ANUBIS · Secrets Management & KMS", group: "Product", icon: KeyRound },
    { id: "access", label: "Access control", group: "Product", icon: Users },
    { id: "security", label: "Keys and audit", group: "Product", icon: ShieldCheck },
    { id: "horus", label: "HORUS · PKI & Certificate Management", group: "Product", icon: BadgeCheck },
    { id: "osiris", label: "OSIRIS · Observability", group: "Product", icon: Activity },
    ...(session.system_admin ? [
      { id: "platform" as const, label: "Platform administration", group: "Administration", icon: Building2 },
      { id: "platform-operations" as const, label: "Platform health and recovery", group: "Administration", icon: ServerCog },
    ] : []),
  ];
  const readiness: Readiness = health.isSuccess ? "ready" : health.isPending ? "checking" : "unavailable";
  const orgScoped = view === "overview" || view === "anubis" || view === "access" || view === "security" || view === "horus" || view === "osiris";

  const picker = orgScoped ? (
    <label className="text-xs text-muted">
      <span className="sr-only">Organization</span>
      <select aria-label="Organization" className="max-w-56 rounded-lg border border-line-strong bg-surface px-3 py-2 text-xs text-text" onChange={(event) => setOrganizationID(event.target.value)} value={organization?.id ?? ""}>
        <option value="">Select organization</option>
        {organizations.data?.items.map((item) => <option key={item.id} value={item.id}>{item.display_name}</option>)}
      </select>
    </label>
  ) : null;

  return (
    <AppShell items={navigation} onSelect={setView} onSignOut={() => void signOut()} organizationPicker={picker} readiness={readiness} userLabel={session.name || session.email || session.principal_id} view={view}>
      <div className="grid gap-6">
        {signOutError && <Alert tone="bad" title={signOutError} />}
        {organizations.error && view !== "overview" && <Alert tone="bad" title={organizations.error instanceof APIError ? organizations.error.message : "Organizations could not be loaded."} />}
        {view === "overview" && <Overview session={session} organization={organization} organizations={organizations.data?.items ?? []} organizationsError={organizations.error} readiness={health.isSuccess} onCreateOrganization={createOrganization} onNavigate={setView} />}
        {view === "anubis" && <AnubisPage key={organization?.id ?? "none"} organization={organization} />}
        {view === "access" && <AccessPage key={organization?.id ?? "none"} organization={organization} />}
        {view === "security" && <SecurityPage key={organization?.id ?? "none"} organization={organization} />}
        {view === "horus" && <HorusPage key={organization?.id ?? "none"} organization={organization} />}
        {view === "osiris" && <OsirisPage key={organization?.id ?? "none"} organization={organization} />}
        {view === "platform" && (session.system_admin ? <PlatformAdminPage /> : <EmptyState title="Platform administrator access required" detail="This area is available only to explicitly granted system administrators." />)}
        {view === "platform-operations" && (session.system_admin ? <PlatformOperationsPage /> : <EmptyState title="Platform administrator access required" detail="Deployment health and recovery are available only to explicitly granted system administrators." />)}
      </div>
    </AppShell>
  );
}

function Overview({
  session,
  organization,
  organizations,
  organizationsError,
  readiness,
  onCreateOrganization,
  onNavigate,
}: {
  session: Session;
  organization: Organization | null;
  organizations: Organization[];
  organizationsError: unknown;
  readiness: boolean;
  onCreateOrganization: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  onNavigate: (view: View) => void;
}) {
  const [createError, setCreateError] = useState("");
  const [creating, setCreating] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    setCreating(true);
    setCreateError("");
    try { await onCreateOrganization(event); } catch (cause) { setCreateError(cause instanceof APIError ? cause.message : "The organization could not be created."); } finally { setCreating(false); }
  }

  const noAccess = organizations.length === 0 && !organizationsError;
  return (
    <>
      <PageHeader
        eyebrow="Rivergate system overview"
        title={`Welcome${session.name ? `, ${session.name}` : ""}.`}
        description="Live readiness and organization data only. Nothing on this page is synthetic."
        actions={<StatusPill tone={readiness ? "ok" : "bad"}>{readiness ? "Platform ready" : "Platform unavailable"}</StatusPill>}
      />
      {Boolean(organizationsError) && <Alert tone="bad" title={organizationsError instanceof APIError ? organizationsError.message : "Organizations could not be loaded."} />}

      {organization ? <OrganizationSummary organization={organization} onNavigate={onNavigate} /> : (
        <div className="grid gap-4 md:grid-cols-2">
          <Stat icon={Building2} label="Organizations" value={organizationsError ? "Unavailable" : String(organizations.length)} detail="Organizations available to this identity" tone={organizationsError ? "warn" : "neutral"} />
          <Stat icon={Activity} label="Rivergate API" value={readiness ? "Ready" : "Unavailable"} detail="Live readiness endpoint" tone={readiness ? "ok" : "bad"} />
        </div>
      )}

      {noAccess && !session.system_admin && <EmptyState title="No organization access" detail="An organization owner must grant your identity membership before you can see projects, keys or audit events." />}

      {session.system_admin && (
        <Card>
          <CardHeader title={organizations.length === 0 ? "Create the first organization" : "Create organization"} description="Creating a tenant also provisions its organization key and grants you owner access." />
          <form className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end" onSubmit={submit}>
            <label className="grid gap-1 text-xs text-muted">Slug<input autoComplete="off" className="rounded-lg border border-line-strong bg-bg px-3 py-2 text-sm text-text" name="slug" pattern="[a-z][a-z0-9-]{0,62}" required /></label>
            <label className="grid gap-1 text-xs text-muted">Display name<input autoComplete="off" className="rounded-lg border border-line-strong bg-bg px-3 py-2 text-sm text-text" name="display_name" required /></label>
            <Button disabled={creating} type="submit" variant="primary">{creating ? "Creating…" : "Create organization"}</Button>
          </form>
          {createError && <p className="mt-3 text-sm text-bad" role="alert">{createError}</p>}
        </Card>
      )}
      {organization && <OrganizationDetails organization={organization} />}
    </>
  );
}

function OrganizationSummary({ organization, onNavigate }: { organization: Organization; onNavigate: (view: View) => void }) {
  const projects = useQuery({ queryKey: ["projects", organization.id], queryFn: () => request<{ items: Project[] }>(`${orgPath(organization.id)}/projects`), retry: false });
  const keys = useQuery({ queryKey: ["keys", organization.id], queryFn: () => request<{ items: KeyMetadata[] }>(`${orgPath(organization.id)}/keys`), retry: false });
  const audit = useQuery({ queryKey: ["audit-preview", organization.id], queryFn: () => request<{ items: AuditEntry[] }>(`${orgPath(organization.id)}/audit?limit=6`), retry: false });

  const activeKeys = keys.data?.items.filter((key) => key.status === "active").length;
  const failures = audit.data?.items.filter((entry) => entry.outcome !== "success").length ?? 0;
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <Stat icon={Boxes} label="Projects" value={projects.isSuccess ? projects.data.items.length : projects.isError ? "Unavailable" : "…"} detail={organization.display_name} />
        <Stat icon={FolderKey} label="Active keys" value={keys.isSuccess ? activeKeys : keys.isError ? "Unavailable" : "…"} detail="Key metadata only; no key material is shown" />
        <Stat icon={History} label="Non-success in last 6 events" value={audit.isSuccess ? failures : audit.isError ? "Unavailable" : "…"} detail="Denied or failed outcomes in the latest audit entries" tone={failures > 0 ? "warn" : "neutral"} />
      </div>
      <Card aria-labelledby="recent-audit">
        <CardHeader id="recent-audit" title="Recent audit events" description="Latest entries from the append-only audit chain." action={<Button onClick={() => onNavigate("security")} variant="ghost">View all</Button>} />
        {audit.isPending && <p className="text-sm text-dim">Loading audit events…</p>}
        {audit.isError && <p className="text-sm text-muted">Audit events are not available to this identity.</p>}
        {audit.isSuccess && audit.data.items.length === 0 && <p className="text-sm text-dim">No audit events recorded yet.</p>}
        {audit.isSuccess && audit.data.items.length > 0 && (
          <ul className="divide-y divide-line">
            {audit.data.items.map((entry) => (
              <li className="flex flex-wrap items-center justify-between gap-2 py-2.5" key={entry.id}>
                <div className="min-w-0"><p className="truncate text-sm text-text">{entry.action}</p><p className="truncate font-mono text-[11px] text-dim">{entry.resource_type} · #{entry.sequence}</p></div>
                <div className="flex items-center gap-3"><StatusPill tone={entry.outcome === "success" ? "ok" : "warn"}>{entry.outcome}</StatusPill><time className="tabular text-[11px] text-dim" dateTime={entry.occurred_at}>{new Date(entry.occurred_at).toLocaleString()}</time></div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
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
  return (
    <Card>
      <CardHeader title="Selected organization" description={`${organization.slug} · ${organization.id}`} />
      <form className="flex flex-wrap items-end gap-3" onSubmit={update}>
        <label className="grid min-w-64 flex-1 gap-1 text-xs text-muted">Display name<input className="rounded-lg border border-line-strong bg-bg px-3 py-2 text-sm text-text" defaultValue={organization.display_name} key={organization.id + organization.display_name} name="display_name" required /></label>
        <Button disabled={busy} type="submit">{busy ? "Saving…" : "Update name"}</Button>
      </form>
      {error && <p className="mt-3 text-sm text-bad" role="alert">{error}</p>}
    </Card>
  );
}
