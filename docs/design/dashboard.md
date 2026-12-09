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
Product          ANUBIS · Secrets Management & KMS   Access control   Keys and audit   HORUS · PKI & Certificate Management
Product           OSIRIS · Organization Observability   (organization-scoped)
Administration   Platform administration   Platform health and recovery   (system admins only)
```

Organization picker lives in the top bar and applies to Overview and the Product group. Platform health is pinned to the sidebar foot and polls `/health/ready` every 15s.

## Layout

- Desktop: 248px sticky sidebar, content max-width 7xl, 24px gaps.
- Below `lg`: sidebar stacks above content; grids collapse to one column.
- Page = `PageHeader` (eyebrow, title, one-line description, optional actions) followed by stat rows, then cards.

## Components (`dashboard/src/components/`)

`Card`/`CardHeader`, `PageHeader`, `Stat`, `StatusPill`, `Alert`, `Meter`, `Button` (primary/secondary/ghost), `EmptyState`, `AppShell`.

OSIRIS uses compact bars for organization-scoped 30-day request trends and certificate expiry buckets, plus stat tiles for 24-hour outcomes and latency. Platform operations retains live pool meters and process-wide counters.

## Pages

- **Overview:** service readiness, selected-organization totals, recent audit activity, and organization setup.
- **ANUBIS:** secret versions and value access, policy management, key metadata and audit views. Secret values are revealed only by explicit, audited actions.
- **HORUS:** CA hierarchy, CSR issuance, renewal and revocation, ACME accounts, Cloudflare DNS-01 setup and public certificate chains. CA private keys remain inside ANUBIS.
- **OSIRIS:** organization-scoped ANUBIS/HORUS operation history, API performance, CA health, certificate expiry, current alerts and usage trends. Shared dependencies are labeled deployment-wide.
- **Platform health and recovery:** system-admin-only process health, encrypted backup status, verification and isolated restore controls.
- **Platform administration and authentication:** OIDC setup, identity access and administrator-only platform controls.

## Deferred

- Native arbitrary log search and trace query: use an OTLP backend that enforces organization-scoped access before sharing trace visibility.
- URL-addressable module views: dashboard selection is still in-memory state, so module views do not yet support deep links or browser back/forward navigation.
