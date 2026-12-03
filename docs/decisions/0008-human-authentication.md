# ADR-0008: Initial human authentication and bootstrap administrator

- **Status:** Accepted for Phase 2 foundation
- **Date:** 2026-12-04
- **Decision owner:** Product owner

## Context

Rivergate needs a first authenticated administrator without a hardcoded default credential, and human identities should use an established identity provider. Machine/workload identity requires a separate trust contract and is not included in this decision.

## Decision

Use one-time local bootstrap for the first system administrator and OpenID Connect for human sign-in. OIDC uses the Authorization Code flow with PKCE S256, exact issuer/client/redirect configuration, a single-use state value, browser binding, and ID-token signature/issuer/audience/expiry/nonce validation. Identity keys are the exact `(issuer, subject)` pair; email is a display/notification claim and never the primary identity key.

The explicit `cmd/bootstrap-admin` command creates a high-entropy, short-lived, single-use credential, stores only its SHA-256 hash in PostgreSQL, and writes the credential to an operator-selected owner-only file. A successfully authenticated OIDC principal may claim it once through `POST /auth/bootstrap/claim`. Consumption, system-administrator grant, and the audit event commit in one PostgreSQL transaction. Server startup never creates a bootstrap credential. The initial credential may be reissued explicitly only after expiry while unclaimed; once claimed, this bootstrap path cannot add further system administrators. The resulting system administrator can configure Rivergate and create organizations but does not bypass the separate authorization decision for secret-value reads.

Authenticated browser sessions use opaque random identifiers. PostgreSQL stores only SHA-256 session and CSRF verifiers plus principal, expiry and revocation state. Session cookies are HttpOnly and SameSite=Lax; production sets Secure, and state-changing requests require a CSRF header matching the browser cookie and stored verifier. OIDC flow state held in Redis is short-lived, single-use, browser-bound and encrypted with a key outside Redis. Do not store raw OIDC tokens, session identifiers or bootstrap credentials in PostgreSQL, Redis, logs, URLs or telemetry. The local Compose environment uses loopback HTTP and therefore does not set Secure cookies; production must terminate TLS and set Secure.

Authentication responses set `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. The callback carries an authorization code in its query as required by the selected OIDC flow; ingress/access logging must omit or redact query strings on `/auth/oidc/callback` so codes and state do not enter logs.

Phase 2 implements human OIDC and bootstrap administration only. Machine identities, workload tokens, additional OIDC providers, and token-exchange APIs require a later decision. Authorization is default-deny and action/resource scoped; a system administrator role is not a blanket secret-read grant. The current roles distinguish organization owner/admin, developer, secret reader, auditor and operator; project/environment bindings use exact scope and inherit organization bindings. Developers and system administrators have no secret-value read permission unless separately granted an allowed tenant role.

The initial role matrix is intentionally small: owners may read metadata/values and manage org policy, keys and membership; admins may read metadata/values and manage policy/membership; developers may read metadata and write secrets but cannot read values; secret readers may read metadata/values; auditors may read metadata/audit; operators may read metadata. System administrators may manage identity/bootstrap and create organizations, but receive no tenant secret permission by virtue of that role. Unlisted role/action pairs are denied.

## Consequences

Deployments must provide an issuer, client ID, client secret file and exact callback URL before OIDC sign-in is enabled. An operator must securely deliver and remove the one-time bootstrap file. Loss of an unexpired bootstrap credential, or expiry after an administrator has already claimed it, requires a separately controlled offline recovery procedure; startup must not silently issue another one. Identity-provider outage prevents new human sign-ins, while existing sessions remain bounded by their eight-hour expiry and revocation state.

## Limits

This ADR does not approve password-based user accounts, bearer tokens in browser storage, automatic email-based account linking, or machine/workload authentication. OIDC provider behavior must be verified against the configured issuer and standard discovery/JWKS endpoints.
