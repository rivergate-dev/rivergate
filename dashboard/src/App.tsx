import { useQuery } from "@tanstack/react-query";
import { Link, Route, Routes } from "react-router";

type Health = { status: "ready" };

async function fetchHealth(): Promise<Health> {
  const response = await fetch("/health/ready", { cache: "no-store" });
  if (!response.ok) throw new Error("Rivergate API is not ready");
  return response.json() as Promise<Health>;
}

function Overview() {
  const health = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealth,
    refetchInterval: 15_000,
  });

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-6xl flex-col px-6 py-10 sm:px-10">
      <header className="flex items-center justify-between border-b border-slate-800 pb-6">
        <Link className="text-xl font-semibold tracking-wide text-white" to="/">
          RIVERGATE
        </Link>
        <span className="rounded-full border border-slate-700 px-3 py-1 text-xs text-slate-300">
          Engineering foundation
        </span>
      </header>

      <section className="grid flex-1 content-center gap-8 py-16 lg:grid-cols-[1.3fr_0.7fr]">
        <div className="max-w-2xl">
          <p className="mb-4 text-sm font-medium uppercase tracking-[0.2em] text-cyan-300">
            Secrets management platform
          </p>
          <h1 className="text-4xl font-semibold leading-tight tracking-tight text-white sm:text-6xl">
            Secure infrastructure starts with a clear foundation.
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-slate-300">
            Rivergate services and the dashboard shell are running. Secret storage,
            identity, and management workflows are not enabled yet.
          </p>
        </div>

        <aside className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-2xl shadow-black/20">
          <h2 className="text-lg font-medium text-white">Service health</h2>
          <p className="mt-2 text-sm text-slate-400">
            Readiness checks PostgreSQL and Redis connectivity.
          </p>
          <div className="mt-6 flex items-center gap-3" role="status" aria-live="polite">
            <span
              className={`size-2.5 rounded-full ${health.isSuccess ? "bg-emerald-400" : health.isPending ? "bg-amber-300" : "bg-rose-400"}`}
            />
            <span className="text-sm text-slate-200">
              {health.isSuccess ? "API ready" : health.isPending ? "Checking services" : "API unavailable"}
            </span>
          </div>
        </aside>
      </section>

      <footer className="border-t border-slate-800 pt-5 text-xs text-slate-500">
        Rivergate · Phase 1 foundation
      </footer>
    </main>
  );
}

export default function App() {
  return (
    <div className="min-h-screen bg-[#0b1020] text-slate-100">
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="*" element={<Overview />} />
      </Routes>
    </div>
  );
}
