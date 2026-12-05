import type { ButtonHTMLAttributes, ComponentType, ReactNode } from "react";
import { CircleAlert, CircleCheck, CircleDashed, TriangleAlert } from "lucide-react";
import { cn } from "../lib/utils";

/* ---- Card ---------------------------------------------------------------- */

export function Card({ className, children, ...rest }: { className?: string; children: ReactNode } & React.HTMLAttributes<HTMLElement>) {
  return <section className={cn("rounded-card border border-line bg-surface p-5", className)} {...rest}>{children}</section>;
}

export function CardHeader({ title, description, action, id }: { title: string; description?: string; action?: ReactNode; id?: string }) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h3 className="text-sm font-semibold text-text" id={id}>{title}</h3>
        {description && <p className="mt-1 text-xs leading-5 text-dim">{description}</p>}
      </div>
      {action}
    </div>
  );
}

/* ---- Page header --------------------------------------------------------- */

export function PageHeader({ eyebrow, title, description, id, actions }: { eyebrow?: string; title: string; description?: string; id?: string; actions?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div className="max-w-3xl">
        {eyebrow && <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-accent-text">{eyebrow}</p>}
        <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-text" id={id}>{title}</h2>
        {description && <p className="mt-2 text-sm leading-6 text-muted">{description}</p>}
      </div>
      {actions}
    </header>
  );
}

/* ---- Status -------------------------------------------------------------- */

export type Tone = "ok" | "warn" | "bad" | "neutral";

const toneStyle: Record<Tone, { text: string; bg: string; border: string; icon: ComponentType<{ className?: string }> }> = {
  ok: { text: "text-ok", bg: "bg-ok-soft", border: "border-ok/25", icon: CircleCheck },
  warn: { text: "text-warn", bg: "bg-warn-soft", border: "border-warn/25", icon: TriangleAlert },
  bad: { text: "text-bad", bg: "bg-bad-soft", border: "border-bad/25", icon: CircleAlert },
  neutral: { text: "text-muted", bg: "bg-surface-2", border: "border-line", icon: CircleDashed },
};

/** Status is never color alone: every pill carries an icon and a text label. */
export function StatusPill({ tone, children }: { tone: Tone; children: ReactNode }) {
  const style = toneStyle[tone];
  const Icon = style.icon;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium", style.text, style.bg, style.border)}>
      <Icon className="size-3.5" aria-hidden="true" />
      {children}
    </span>
  );
}

export function Alert({ tone = "warn", title, children }: { tone?: Exclude<Tone, "ok" | "neutral">; title: string; children?: ReactNode }) {
  const style = toneStyle[tone];
  const Icon = style.icon;
  return (
    <div className={cn("flex gap-3 rounded-card border p-4", style.bg, style.border)} role={tone === "bad" ? "alert" : "status"}>
      <Icon className={cn("mt-0.5 size-4 shrink-0", style.text)} aria-hidden="true" />
      <div className="min-w-0 text-sm">
        <p className={cn("font-semibold", style.text)}>{title}</p>
        {children && <div className="mt-1.5 leading-6 text-muted">{children}</div>}
      </div>
    </div>
  );
}

/* ---- Stat tile ----------------------------------------------------------- */

export function Stat({ label, value, detail, tone = "neutral", icon: Icon }: { label: string; value: ReactNode; detail?: ReactNode; tone?: Tone; icon?: ComponentType<{ className?: string }> }) {
  const flagged = tone === "warn" || tone === "bad";
  return (
    <article className={cn("rounded-card border bg-surface p-5", flagged ? toneStyle[tone].border : "border-line")}>
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-xs font-medium text-muted">{label}</h3>
        {Icon && <Icon className="size-4 text-dim" aria-hidden="true" />}
      </div>
      <p className={cn("tabular mt-3 text-2xl font-semibold tracking-tight", flagged ? toneStyle[tone].text : "text-text")}>{value}</p>
      {detail && <p className="mt-2 text-xs leading-5 text-dim">{detail}</p>}
    </article>
  );
}

/* ---- Meter (single-value utilisation; one hue, warns near capacity) ------ */

export function Meter({ value, max, label, warnAt = 0.9 }: { value: number; max: number; label: string; warnAt?: number }) {
  const ratio = max > 0 ? Math.min(Math.max(value / max, 0), 1) : 0;
  const hot = ratio >= warnAt;
  return (
    <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value} className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2">
      <div className={cn("h-full rounded-full transition-[width]", hot ? "bg-warn" : "bg-accent-strong")} style={{ width: `${ratio * 100}%` }} />
    </div>
  );
}

/* ---- Button -------------------------------------------------------------- */

type ButtonVariant = "primary" | "secondary" | "ghost";
const buttonStyle: Record<ButtonVariant, string> = {
  primary: "bg-accent text-accent-ink hover:bg-accent-hover font-semibold",
  secondary: "border border-line-strong text-text hover:bg-surface-2",
  ghost: "text-muted hover:bg-surface-2 hover:text-text",
};

export function Button({ variant = "secondary", className, ...rest }: { variant?: ButtonVariant } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return <button className={cn("inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-xs transition disabled:cursor-not-allowed disabled:opacity-50", buttonStyle[variant], className)} type="button" {...rest} />;
}

/* ---- Definition rows / empty state --------------------------------------- */

export function EmptyState({ title, detail, action }: { title: string; detail: string; action?: ReactNode }) {
  return (
    <div className="rounded-card border border-dashed border-line-strong p-8 text-center">
      <p className="text-sm font-semibold text-text">{title}</p>
      <p className="mx-auto mt-2 max-w-md text-xs leading-5 text-dim">{detail}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
