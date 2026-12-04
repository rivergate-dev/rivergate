import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, NavLink, Route, Routes } from "react-router";

type Health = { status: "ready" };

async function fetchHealth(): Promise<Health> {
  const response = await fetch("/health/ready", { cache: "no-store" });
  if (!response.ok) throw new Error("Rivergate API is not ready");
  return response.json() as Promise<Health>;
}

function DashboardLayout({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  const health = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealth,
    refetchInterval: 15_000,
  });

  const navigation: Array<{ to: string; label: string; code: string; end?: boolean }> = [
    { to: "/", label: "Overview", code: "RG", end: true },
  ];

  return (
    <div className="min-h-screen bg-[#080d19] text-slate-100 lg:grid lg:grid-cols-[260px_minmax(0,1fr)]">
      <aside className="border-b border-white/10 bg-[#0b1221] px-5 py-5 lg:flex lg:min-h-screen lg:flex-col lg:border-b-0 lg:border-r lg:px-4 lg:py-6">
        <Link className="flex items-center gap-3 px-2" to="/" aria-label="Rivergate home">
          <span className="grid size-10 place-items-center rounded-xl bg-cyan-300 text-sm font-black tracking-tight text-slate-950">
            RG
          </span>
          <span>
            <span className="block text-sm font-bold tracking-[0.18em] text-white">RIVERGATE</span>
            <span className="mt-0.5 block text-[11px] text-slate-500">Secrets control plane</span>
          </span>
        </Link>

        <div className="mt-8">
          <p className="px-3 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">
            Workspace
          </p>
          <nav aria-label="Main navigation" className="mt-3 grid gap-1">
            {navigation.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `group flex min-h-12 items-center gap-3 rounded-xl px-3 py-2.5 transition ${
                    isActive
                      ? "bg-white/[0.08] text-white ring-1 ring-inset ring-white/10"
                      : "text-slate-400 hover:bg-white/[0.04] hover:text-white"
                  }`
                }
              >
                <span className="grid size-8 shrink-0 place-items-center rounded-lg border border-white/10 bg-black/20 text-[10px] font-bold tracking-wider text-cyan-200">
                  {item.code}
                </span>
                <span className="min-w-0">
                  <span className="block text-xs font-semibold">{item.label}</span>
                </span>
              </NavLink>
            ))}
          </nav>
        </div>

        <div className="mt-7 rounded-xl border border-white/8 bg-white/[0.025] p-3.5 lg:mt-auto">
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs font-medium text-slate-300">Platform health</span>
            <span
              className={`size-2 rounded-full ${health.isSuccess ? "bg-emerald-400" : health.isPending ? "bg-amber-300" : "bg-rose-400"}`}
            />
          </div>
          <p className="mt-2 text-[11px] leading-5 text-slate-500" role="status" aria-live="polite">
            {health.isSuccess ? "API, PostgreSQL, and Redis are ready" : health.isPending ? "Checking services" : "API or a required service is unavailable"}
          </p>
        </div>
        <p className="mt-5 px-2 text-[10px] text-slate-600">RIVERGATE · ANUBIS + THOTH</p>
      </aside>

      <div className="min-w-0">
        <header className="flex min-h-[76px] items-center justify-between border-b border-white/8 px-6 sm:px-9">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Rivergate workspace</p>
            <h1 className="mt-1 text-sm font-semibold text-slate-100">{title}</h1>
          </div>
          <span className="rounded-full border border-white/10 px-3 py-1.5 text-[10px] font-medium uppercase tracking-[0.12em] text-slate-400">
            Development
          </span>
        </header>
        <main className="mx-auto w-full max-w-6xl px-6 py-9 sm:px-9 sm:py-12">{children}</main>
      </div>
    </div>
  );
}

function Overview() {
  return (
    <DashboardLayout title="Overview">
      <section className="grid gap-8 lg:grid-cols-[minmax(0,1.35fr)_minmax(280px,0.65fr)]">
        <div className="rounded-3xl border border-white/8 bg-[radial-gradient(ellipse_at_top_left,_var(--tw-gradient-stops))] from-cyan-400/[0.11] via-[#101a2c] to-[#0d1423] p-7 sm:p-10">
          <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-cyan-200">Secrets management platform</p>
          <h2 className="mt-5 max-w-2xl text-3xl font-semibold leading-tight tracking-tight text-white sm:text-5xl">
            Secure infrastructure starts with a clear foundation.
          </h2>
          <p className="mt-5 max-w-2xl text-sm leading-7 text-slate-300 sm:text-base">
            Rivergate services and the dashboard shell are running. The secrets API foundation is in place; dashboard workflows are not enabled yet.
          </p>
        </div>

        <section className="rounded-3xl border border-white/8 bg-[#0d1423] p-6" aria-labelledby="modules-heading">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">Product areas</p>
              <h2 className="mt-1 text-lg font-semibold text-white" id="modules-heading">Rivergate modules</h2>
            </div>
            <span className="rounded-md border border-white/10 px-2 py-1 text-[9px] font-semibold uppercase tracking-wider text-slate-500">2 modules</span>
          </div>
          <div className="mt-5 grid gap-3">
            <ModuleCard
              code="A"
              name="ANUBIS"
              category="Secrets Management & KMS"
              description="Encrypted secrets, scoped access, and immutable version history."
              status="API foundation"
              statusTone="cyan"
            />
            <ModuleCard
              code="T"
              name="THOTH"
              category="Observability"
              description="A home for service health, operational signals, and system activity."
              status="Planned"
              statusTone="slate"
            />
          </div>
        </section>
      </section>
      <footer className="mt-8 border-t border-white/8 pt-5 text-[11px] text-slate-600">
        Rivergate · ANUBIS Secrets Management & KMS · THOTH Observability
      </footer>
    </DashboardLayout>
  );
}

function ModuleCard({
  code,
  name,
  category,
  description,
  status,
  statusTone,
}: {
  code: string;
  name: string;
  category: string;
  description: string;
  status: string;
  statusTone: "cyan" | "slate";
}) {
  return (
    <article className="rounded-2xl border border-white/8 bg-white/[0.025] p-4">
      <div className="flex items-start gap-3">
        <span className="grid size-9 shrink-0 place-items-center rounded-xl border border-cyan-200/15 bg-cyan-200/[0.06] text-xs font-bold text-cyan-100">{code}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold tracking-wide text-white">{name}</h3>
              <p className="mt-0.5 text-[11px] text-slate-500">{category}</p>
            </div>
            <span className={`rounded-full px-2.5 py-1 text-[9px] font-semibold uppercase tracking-wider ${statusTone === "cyan" ? "bg-cyan-200/10 text-cyan-100" : "bg-white/[0.06] text-slate-400"}`}>
              {status}
            </span>
          </div>
          <p className="mt-3 text-xs leading-5 text-slate-400">{description}</p>
        </div>
      </div>
    </article>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Overview />} />
      <Route path="*" element={<Overview />} />
    </Routes>
  );
}
