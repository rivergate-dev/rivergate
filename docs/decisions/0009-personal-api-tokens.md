# ADR-0009: User-bound personal API tokens

**Status:** Accepted for Phase 4

## Context

The REST API needs a credential usable by the Go CLI and SDK. Browser sessions are cookie-based and protected by CSRF checks, while the API must continue to authorize each resource operation against Rivergate's existing tenant policy model.

## Decision

- Issue high-entropy opaque personal API tokens only from an active OIDC browser session with a valid CSRF token.
- Bind each token to the signed-in principal. A token inherits current memberships and policies for that principal; it carries no independent role, organization grant, or scope.
- Return the raw token once. Store only its SHA-256 verifier in PostgreSQL. Never include token values in audit records, logs, metadata responses, or URLs.
- Require a caller-supplied display name and expiry of 1–90 days. Support owner-only metadata listing and immediate revocation.
- Commit token issue and revoke audit records in the same transaction as their state changes. Reject secret reads unless the ADR-0006 read audit commits.
- Require TLS outside loopback development. CLI config uses owner-only filesystem permissions; environment injection is available for automation.

## Consequences

This supplies a CLI/SDK flow for human users. Removing a user's membership, policy or identity access applies to their API tokens on the next request. Personal tokens still represent that user's full effective access. Workloads must use distinct machine principals with scoped policies and short-lived exchange tokens as described in ADR-0007 and ADR-0014; do not use a human personal token as a production workload identity. Token-level scopes, OAuth client credentials, distributed rate limiting and a dashboard token management screen remain follow-up work.
