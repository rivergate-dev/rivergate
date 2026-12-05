# ADR-0008: Bootstrap administrator and Keycloak human authentication

- **Status:** Accepted; implementation added, manual verification and independent review pending
- **Date:** 2026-12-04
- **Decision owner:** Product owner

## Context

Rivergate must be usable for first-time setup before an identity provider is configured. After setup, Keycloak is the human identity provider: it handles user passwords, MFA and identity lifecycle, while Rivergate validates OIDC identities and assigns Rivergate organizations and roles. Machine/workload identity is outside this decision.

The prior Phase 2 implementation did not meet this contract: it issued a one-time bootstrap bearer token for an OIDC-authenticated identity to claim and loaded OIDC settings from process configuration at startup. The obsolete token command and route have been removed. The replacement implementation now provides local password bootstrap, forced password change, encrypted administrator-managed OIDC configuration, explicit identity grants and bounded operator recovery. Manual verification and independent security review remain outstanding.

## Decision

### Initial setup

An explicit first-run bootstrap creates one local system administrator before OIDC is configured. Setup generates a high-entropy initial password or accepts one supplied by the operator. The initial password is delivered once through a protected owner-only file or an equivalently protected setup channel; it is never printed, logged, or stored in recoverable form. Rivergate stores only an Argon2id password verifier with parameters recorded for future rehashing. The account is marked `password_change_required` and cannot perform administrative work until the password has been changed.

The password-change flow issues only a restricted setup session until the change commits. Passwords are not stored in PostgreSQL, Redis, configuration files, application logs, audit records, or telemetry. Login and password-change endpoints require TLS outside loopback development, CSRF protection where cookies are used, bounded request sizes, generic failure responses, and rate limiting. Authentication and credential changes are durably audited; a failed audit commit fails the operation closed.

The local administrator uses an authenticated, CSRF-protected Rivergate administration flow to configure the Keycloak OIDC provider. OIDC login remains unavailable until configuration is complete and validated. The provider configuration is versioned. The client secret is encrypted at rest using the configured key-provider abstraction and authenticated associated data bound to the provider and configuration version; it is never stored as plaintext in PostgreSQL or Redis. Root key material remains outside PostgreSQL and Redis. Issuer, client ID, exact redirect URI, discovery metadata and operational status may be stored as non-secret configuration. Provider changes and secret replacement are audited, and old secret material is not returned by read APIs.

### Normal sign-in and authorization mapping

Normal human sign-in uses Keycloak through OpenID Connect Authorization Code with PKCE S256. Rivergate validates the configured issuer, signature, audience, expiry, nonce, state, browser binding and exact redirect URI before creating a session. Keycloak owns passwords, MFA and identity lifecycle. Rivergate owns application sessions, organization membership, policy bindings and Rivergate roles.

An identity is keyed by the exact `(issuer, subject)` pair. Email is mutable display metadata and is never sufficient to link or grant an account. Rivergate administrators explicitly map an authenticated OIDC identity to organizations and roles. A newly authenticated but unmapped identity has no organization permissions. The first OIDC system administrator must be explicitly granted that role by the local bootstrap administrator through an audited handoff; there is no automatic first-user, domain, or email-based administrator rule.

Authenticated sessions use opaque random identifiers. PostgreSQL stores only SHA-256 session and CSRF verifiers plus principal, expiry and revocation state. Session cookies are HttpOnly and SameSite=Lax; production sets Secure, and state-changing browser requests require a CSRF header matching the browser cookie and stored verifier. OIDC flow state is short-lived, single-use, browser-bound and encrypted when placed in Redis. Do not store raw OIDC tokens, session identifiers or credentials in PostgreSQL, Redis, logs, URLs or telemetry. Callback query strings must be redacted from ingress/access logs.

Authorization remains default-deny and action/resource scoped. A Rivergate system administrator does not receive secret-value read permission by virtue of the system role. The existing organization role matrix and scoped access policy rules continue to apply to OIDC principals.

### Local account lifecycle

Keycloak is used for normal operation. After the local administrator verifies that at least one OIDC identity has received system-administrator access, disable local password login for normal use. Retain the single bootstrap identity and its recovery capability, but keep recovery login disabled unless an operator deliberately activates it through a documented trusted out-of-band procedure. An OIDC outage must never activate recovery automatically.

Recovery activation is an out-of-band `recovery-admin` CLI action against the trusted Rivergate host and database. It is available only after an OIDC identity has received system-admin access and normal local login has been disabled. The default activation is 15 minutes; an operator may choose a shorter positive duration, and one hour is the hard maximum. The expiry is stored using PostgreSQL time and enforced by every API instance. Activation requires a new local password change, revokes prior local sessions, and is durably audited in the same transaction. Each recovery login/use is audited before a session is issued. An administrator must run `recovery-admin` deactivation to record closure; it is permitted after expiry, revokes local sessions and API tokens, and is durably audited. Login stops automatically at expiry, and another activation is blocked until the prior activation has been closed. An OIDC outage never activates recovery, and there is no permanently enabled local-admin backdoor. Alert delivery is not implemented; operators must monitor the durable audit events.

Do not create additional local users by default. The recovery account receives no authorization bypass: system-admin permissions remain separate from tenant membership and secret-value access. Apply the accepted password verifier, generic failures, rate limits, session controls, CSRF protections and explicit revocation. Resetting a lost bootstrap password requires an explicit operator-controlled recovery procedure, not a default credential or silent startup reset.

## Consequences

The bootstrap command, identity schema, login/session flow, encrypted OIDC configuration API, recovery CLI and OpenAPI contract are implemented. OIDC settings no longer come from process environment. Existing API tokens remain principal-bound and inherit the principal's current Rivergate policies; they do not bypass authorization. The browser dashboard has no completed sign-in/admin workflow yet; these flows can be exercised through the HTTP API.

Identity-provider outage prevents new OIDC sign-ins; it does not enable local recovery. Operators may activate the recovery path only through the explicit out-of-band procedure, and only for its bounded activation window. Existing Rivergate sessions remain bounded by their expiry and revocation state. Disabling a Keycloak account does not notify Rivergate automatically; a Rivergate system administrator can disable the exact OIDC identity through the audited status API, which revokes its Rivergate sessions and personal API tokens. Re-enabling an identity does not recreate those credentials.

## Security requirements and limits

- Do not automatically link identities by email, including verified email.
- Do not grant privileges to the first OIDC login or all users from a domain.
- Do not retain or return a plaintext Keycloak client secret after it has been submitted.
- Do not store root keys, local passwords, raw bearer credentials or raw browser session values in PostgreSQL or Redis.
- Do not treat hash chaining alone as audit immutability; retain ADR-0006's separate signing/checkpoint controls and fail-closed secret-read rule.
- Machine identities, workload tokens, token exchange, multiple concurrently active human providers and external identity provisioning protocols require separate design decisions.

The Argon2id verifier parameters are currently encoded with each password verifier. Review deployment performance and password policy during the independent security review. This ADR does not close Phase 2 sign-off by itself; disposable bootstrap/OIDC/recovery exercises and recorded evidence are still required.
