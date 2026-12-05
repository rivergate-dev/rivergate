import type { ComponentType, ReactNode } from "react";
import { Link } from "react-router";
import { LogOut } from "lucide-react";
import { cn } from "../lib/utils";
import { Button, StatusPill } from "./ui";

export type NavItem<V extends string> = { id: V; label: string; group: string; icon: ComponentType<{ className?: string }> };
export type Readiness = "ready" | "checking" | "unavailable";

type Props<V extends string> = {
  items: NavItem<V>[];
  view: V;
  onSelect: (view: V) => void;
  readiness: Readiness;
  userLabel: string;
  organizationPicker?: ReactNode;
  onSignOut: () => void;
  children: ReactNode;
};

export function AppShell<V extends string>({ items, view, onSelect, readiness, userLabel, organizationPicker, onSignOut, children }: Props<V>) {
  const groups = [...new Set(items.map((item) => item.group))];
  const current = items.find((item) => item.id === view);
  return (
    <div className="min-h-screen bg-bg text-text lg:grid lg:grid-cols-[248px_minmax(0,1fr)]">
      <aside className="border-b border-line bg-surface px-4 py-4 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:border-b-0 lg:border-r lg:py-5">
        <Link className="flex items-center gap-3 px-2" to="/" aria-label="Rivergate home">
          <span className="grid size-9 place-items-center rounded-lg bg-accent text-xs font-black tracking-tight text-accent-ink">RG</span>
          <span>
            <span className="block text-sm font-bold tracking-[0.16em]">RIVERGATE</span>
            <span className="block text-[11px] text-dim">Secrets control plane</span>
          </span>
        </Link>

        <nav aria-label="Main navigation" className="mt-6 grid gap-5 lg:flex-1 lg:overflow-y-auto">
          {groups.map((group) => (
            <div key={group}>
              <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">{group}</p>
              <div className="grid gap-0.5">
                {items.filter((item) => item.group === group).map((item) => {
                  const active = item.id === view;
                  const Icon = item.icon;
                  return (
                    <button
                      aria-current={active ? "page" : undefined}
                      className={cn("flex w-full items-center gap-3 rounded-lg border-l-2 px-3 py-2 text-left text-[13px] font-medium transition", active ? "border-accent bg-surface-2 text-text" : "border-transparent text-muted hover:bg-surface-2/60 hover:text-text")}
                      key={item.id}
                      onClick={() => onSelect(item.id)}
                      type="button"
                    >
                      <Icon className={cn("size-4 shrink-0", active ? "text-accent" : "text-dim")} />
                      {item.label}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="mt-6 rounded-lg border border-line bg-bg/40 p-3 lg:mt-4" role="status" aria-live="polite">
          <p className="mb-2 text-[11px] font-medium text-muted">Platform health</p>
          {readiness === "ready" && <StatusPill tone="ok">API, PostgreSQL, Redis ready</StatusPill>}
          {readiness === "checking" && <StatusPill tone="neutral">Checking services</StatusPill>}
          {readiness === "unavailable" && <StatusPill tone="bad">Service unavailable</StatusPill>}
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex min-h-16 flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3 sm:px-8">
          <h1 className="text-sm font-semibold">{current?.label}</h1>
          <div className="flex flex-wrap items-center gap-3">
            {organizationPicker}
            <span className="max-w-48 truncate text-xs text-muted" title={userLabel}>{userLabel}</span>
            <Button onClick={onSignOut} variant="ghost"><LogOut className="size-3.5" aria-hidden="true" />Sign out</Button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-5 py-7 sm:px-8 sm:py-8">{children}</main>
        <footer className="border-t border-line px-6 py-4 text-center text-[10px] text-dim">RIVERGATE · ANUBIS Secrets Engine · THOTH health</footer>
      </div>
    </div>
  );
}
