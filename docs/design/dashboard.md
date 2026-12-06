# Dashboard design

Rivergate's authenticated dashboard (`dashboard/`). It is a calm, dense, operator-grade console for secrets and keys, not a marketing surface. It shares brand tokens with rivergate.dev but not its layout.

## Principles

1. **Real data only.** No synthetic metrics, sparklines or placeholders. If a value is unavailable, say "Unavailable".
2. **Secrets never decorate.** Values, wrapped keys and key bytes are never shown in summaries or previews; reveal is always an explicit action.
3. **Status is never color alone.** Every status carries an icon and a text label (`StatusPill`, `Alert`).
4. **Color has jobs.** Teal accent = primary action and current location. Green/amber/red = status only. Violet is reserved for future categorical use.
5. **One component layer.** Pages compose `components/ui.tsx` and `components/AppShell.tsx`; they do not use raw hex, slate or white-alpha colors.

## Tokens

Defined in `dashboard/src/index.css` under `@theme`, mirroring `rivergate-website/theme.css` (dark).

| Token | Use |
|---|---|
| `bg`, `surface`, `surface-2` | page, card, raised/hover |
| `line`, `line-strong` | card borders, input borders |
| `text`, `muted`, `dim` | primary, secondary, tertiary text |
| `accent`, `accent-hover`, `accent-ink` | primary button, active nav marker |
| `ok`, `warn`, `bad` (+ `-soft`) | status only |

Type: Inter; 24px page title, 14px section/card title, 13px nav, 12px labels and details. Numbers use `tabular`. Radius: `rounded-card` (14px) for cards, `rounded-lg` for controls.

## Information architecture

```
Rivergate        Overview
Product          ANUBIS · Secrets Engine   Access control   Keys and audit
Administration   Platform administration   OSIRIS · Observability     (system admins only)
```

Organization picker lives in the top bar and applies to Overview and the Product group. Platform health is pinned to the sidebar foot and polls `/health/ready` every 15s.

## Layout

- Desktop: 248px sticky sidebar, content max-width 7xl, 24px gaps.
- Below `lg`: sidebar stacks above content; grids collapse to one column.
- Page = `PageHeader` (eyebrow, title, one-line description, optional actions) followed by stat rows, then cards.

## Components (`dashboard/src/components/`)

`Card`/`CardHeader`, `PageHeader`, `Stat`, `StatusPill`, `Alert`, `Meter`, `Button` (primary/secondary/ghost), `EmptyState`, `AppShell`.

Charts: none yet. OSIRIS exposes only process-lifetime counters, so it uses stat tiles and a single-value `Meter` (PostgreSQL pool). Add time-series charts only once the API exposes history, following the dataviz rules (one axis, thin marks, legend, table view).

## Pages

- **Overview** (redesigned): readiness pill; selected-organization stats (projects, active keys, non-success among latest 6 audit events); recent audit list; create/rename organization. Audit/keys panels degrade to "not available to this identity" on 403.
- **OSIRIS** (redesigned): alerts first, API stats, two pool cards, rotation/lease stats, dependency list, worker job table, export/privacy note.
- **Secrets, Access, Keys and audit, Platform admin, Auth pages** (pending): still use the old hardcoded dark classes. Migrate one page per change, replacing hex/slate classes with tokens and ad hoc boxes with `Card`, `StatusPill`, `Alert`, `EmptyState`.

## Deferred

- Light theme and toggle: add a `[data-theme="light"]` token block (values in rivergate-website/theme.css) once no page uses hardcoded colors.
- Routing: views are component state today; moving to URL routes (`/secrets`, `/osiris`) enables deep links and browser back.
- Secrets workspace: master-detail layout (project/env tree, secret list, detail drawer) is the biggest remaining design task.
