# Architecture decision register

These records track Phase 0 decisions and remaining design details. The product owner supplied the key custody, key isolation and audit integrity decisions on 2026-12-04; those ADRs are marked accepted. **Proposed** choices remain recommendations and **Open** details must be resolved before their dependent implementation milestone.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | modular monolith with separate API and worker processes | Proposed |
| [0002](0002-envelope-encryption.md) | per-version AES-256-GCM envelope encryption and immutable versions | Accepted for format/hierarchy; implementation review before production |
| [0003](0003-key-custody-and-bootstrap.md) | local root-key custody initially; external KMS/HSM adapter architecture | Accepted |
| [0004](0004-durable-jobs-and-redis.md) | PostgreSQL outbox/job state with Redis Streams delivery | Proposed |
| [0005](0005-tenant-isolation.md) | organization KEK, project key, per-version DEK; tenant-scoped SQL | Accepted |
| [0006](0006-audit-integrity.md) | append-only PostgreSQL audit, hash chain, separate signing keys, signed checkpoints, fail-closed reads | Accepted; retention and export operations remain open |
| [0007](0007-operator-identity.md) | projected Kubernetes JWT with direct issuer/JWKS validation and five-minute opaque Rivergate token exchange | Accepted; API/Operator implementation in progress; manual verification pending |
| [0008](0008-human-authentication.md) | local password bootstrap followed by administrator-configured Keycloak OIDC; explicit Rivergate identity/role mapping; disable normal local login after OIDC-admin handoff and allow only explicitly activated, time-limited recovery (15m default, 1h maximum) | Accepted; implementation present, manual verification and independent review pending |
| [0009](0009-personal-api-tokens.md) | principal-bound personal API tokens for CLI and SDK | Accepted for Phase 4; independent machine identities/scopes deferred |
| [0010](0010-project-key-rotation-jobs.md) | durable, batched project-key rotation that rewraps per-version DEKs and retains historical keys | Accepted; automated checks developer-reported passing on 2026-12-04, manual recovery review pending |
| [0011](0011-postgresql-dynamic-credential-leases.md) | PostgreSQL dynamic credentials with organization-KEK-wrapped provider config, one-hour default/24-hour maximum leases, durable expiry/revocation and audit-gated responses | Automated checks developer-reported passing 2026-12-04; target and recovery review pending |
| [0012](0012-hierarchical-key-rotation.md) | Audited root and organization key rewrapping with durable batches, deployment root pinning, and retained-key recovery | Automated checks developer-reported passing 2026-12-04; operational exercise pending |
| [0013](0013-static-secret-rotation-schedules.md) | Durable per-secret due requests completed by publishing a replacement secret version; no automatic external credential mutation | General checks developer-reported passing 2026-12-04; no dedicated behavior test; operator exercise pending |

Remaining open items are intentionally listed in their ADRs and do not authorize insecure defaults. The key bootstrap, backup, recovery, compromise and rotation procedures were reviewed before Phase 1 began. Phases 1 and 3 implementation and developer-reported verification were reported complete. The revised Phase 2 authentication flow and Phase 4 auth/API code are implemented; Phase 2 sign-off remains open pending manual disposable bootstrap/OIDC/recovery smoke, independent security review, finding closure and evidence. Phase 4 manual verification is pending. Phase 6 automated checks were developer-reported passing on 2026-12-04; disposable rotation/provider recovery exercises remain open. See the [product roadmap](../product-roadmap.md) for current scope and phase status. Production export/WORM sink, general outbox/Redis Streams delivery and external KMS/HSM adapters remain future work.
