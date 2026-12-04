# Phase 2 security foundation closeout

**Status:** Phase 2 implementation and developer verification complete; independent security review pending. Phase 3 core implementation and developer-reported verification are complete. Phase 4 client/API verification remains pending.

## Implemented scope

- **Key custody and envelopes:** `keyprovider.Provider` and a versioned local root-key ring; AES-256-GCM envelope and key-wrap formats; canonical versioned AAD; a fresh DEK for each envelope encryption; wrapped organization KEK and project key metadata in PostgreSQL. Root key material is held only in protected local files and process memory, never PostgreSQL or Redis. OIDC flow encryption uses a temporary key wrapped by the root provider and stores only encrypted flow data in Redis.
- **Human authentication:** OIDC Authorization Code with PKCE S256; one-use state, nonce, browser binding, exact configured issuer and callback host/path; signature, issuer, audience, expiry and nonce validation. PostgreSQL stores issuer/subject identities, SHA-256 session/CSRF verifiers, expiry and revocation state. Browser sessions are eight hours; production cookies set Secure, HttpOnly where applicable and SameSite=Lax.
- **Initial administrator:** an explicit `cmd/bootstrap-admin` command writes a short-lived one-time credential to an owner-only file and stores only its hash in PostgreSQL. An active OIDC identity claims it once. Claim, role grant and audit append share a transaction. Startup never issues credentials; after the first claim this bootstrap path cannot grant another system administrator.
- **Authorization and tenants:** tenant identity, organization membership and policy-binding schema; audited organization creation and membership assignment; default-deny action rules for owner, admin, developer, secret reader, auditor, operator and system administrator. Active identity, membership and organization state are checked with the policy binding. A system administrator does not receive secret-value read permission from that role.
- **Audit integration:** authentication/session/bootstrap, organization membership and key creation mutations append audit records in their PostgreSQL transactions. The prior Phase 2 audit foundation remains append-only, hash-chained and periodically signed with a separately protected Ed25519 key. Secret read gate semantics remain fail-closed under ADR-0006.
- **Configuration and local operation:** OIDC settings are validated as a complete set; client secret is read from a protected file; production API startup requires OIDC and production cookie security. Compose mounts the OIDC secret only into the API. Local bootstrap and OIDC setup are documented in [development operations](../operations/development.md).

## Explicit limits

Phase 2 has no secret metadata/value API, no dashboard sign-in UI, no machine identities, no external KMS/HSM adapters, no automated organization/project/root rewrap or DEK rotation workers, no external checkpoint export/WORM adapter, no production database role separation/RLS, and no distributed authentication rate limiter. Key backup, recovery, compromise and rotation sequences are documented in [key lifecycle procedures](key-lifecycle.md); those sequences are not an implemented rotation or recovery service. Local file custody is not equivalent to HSM custody. Hash chaining alone does not guarantee immutability. Phase 2 does not implement break-glass.

## Key procedure review

- **Bootstrap:** root generation is explicit and refuses replacement; API/worker startup fails if the configured root keyring is missing or unsafe. Root key files are outside PostgreSQL/Redis and checked for effective-user ownership and owner-only permissions. The bootstrap-admin token is a separate one-time credential, stored by hash and emitted to an exclusive owner-only file. Neither startup path silently creates a replacement credential or root key.
- **Backup and restore:** a PostgreSQL backup alone is insufficient. Operators must preserve the exact root-key versions and audit signing key through separate protected recovery paths, then verify them in an isolated restore before traffic is served. No automated backup or recovery workflow exists.
- **Compromise:** response procedures preserve old key material until reachable child keys have been rewrapped and verified, then require rotation of the actual application credentials if plaintext may have escaped. Rewrapping cannot revoke copied plaintext or keys. No automated quarantine or rewrap workflow exists.
- **Rotation:** root versions and wrapped organization/project key version metadata are represented, but the current key-management service only creates initial active organization/project keys and unwraps existing keys. It does not transition active versions or rewrap children. Root, organization, project and DEK rotation remain documented operator designs and later workflow implementation; do not treat them as supported automated operations.

This procedure review confirms the custody and failure boundaries are documented. Production use remains gated on an exercised recovery/rotation plan and independent security review.

## Verification evidence and remaining review gate

Developer-run verification reported on 2026-12-04 passed:

- `make test`: Go unit tests and dashboard tests.
- `make test-integration`: PostgreSQL and Redis integration suite, including audit chain/checkpoint, key hierarchy and identity/tenant authorization.
- `make lint`: `go vet` and dashboard ESLint.
- `make build`: Go services and dashboard production build.
- `docker compose config --quiet`: Compose configuration validation.

The identity integration suite uses synthetic OIDC claims and a disposable system-role fixture; it deliberately does not consume the installation-wide bootstrap credential. Bootstrap claim/replay and configured-provider OIDC login still need an operational smoke exercise against a disposable database/provider. Independent reviewers should inspect OIDC/session/CSRF handling, bootstrap issuance and recovery limits, key custody and loss response, crypto/AAD contracts, tenant role decisions and query scopes, audit transaction behavior, plus backup/recovery/compromise/rotation runbooks.

The user explicitly authorized Phase 3 implementation before the independent security review and bootstrap/OIDC operational smoke exercise. Those checks remain gates before broader rollout. Every secret-value read must authorize first and must not return bytes unless its durable audit success event commits.

## Design records

- [ADR-0002: Envelope encryption](../decisions/0002-envelope-encryption.md)
- [ADR-0003: Key custody and bootstrap](../decisions/0003-key-custody-and-bootstrap.md)
- [ADR-0005: Tenant isolation and key scope](../decisions/0005-tenant-isolation.md)
- [ADR-0006: Audit integrity and fail-closed reads](../decisions/0006-audit-integrity.md)
- [ADR-0008: Human authentication and bootstrap administrator](../decisions/0008-human-authentication.md)
