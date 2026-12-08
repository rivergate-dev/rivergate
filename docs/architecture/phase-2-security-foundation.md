# Phase 2 security foundation closeout

**Status:** Security primitives and Phase 3 core implementation were reported verified. The revised ADR-0008 local-password bootstrap, administrator-managed OIDC, explicit identity grant and operator recovery paths have now been implemented. Manual verification and independent review remain gates; Phase 2 sign-off is not yet recorded. Phase 4 client/API manual verification is pending.

## Implemented scope

- **Key custody and envelopes:** `keyprovider.Provider` and a versioned local root-key ring; AES-256-GCM envelope and key-wrap formats; canonical versioned AAD; a fresh DEK for each envelope encryption; wrapped organization KEK and project key metadata in PostgreSQL. Root key material is held only in protected local files and process memory, never PostgreSQL or Redis. OIDC flow encryption uses a temporary key wrapped by the root provider and stores only encrypted flow data in Redis.
- **Human authentication:** OIDC Authorization Code with PKCE S256; one-use state, nonce, browser binding, exact configured issuer and callback host/path; signature, issuer, audience, expiry and nonce validation. PostgreSQL stores issuer/subject identities, SHA-256 session/CSRF verifiers, expiry and revocation state. Browser sessions are eight hours; production cookies set Secure, HttpOnly where applicable and SameSite=Lax.
- **Initial administrator:** `cmd/bootstrap-admin` creates one local administrator with a generated password in an exclusive owner-only file and stores only its Argon2id verifier. First login is restricted to password change. The local login is rate-limited and audited. An authenticated system administrator can configure a versioned Keycloak OIDC provider; its client secret is encrypted with a fresh DEK wrapped by the configured root provider. Exact `(issuer, subject)` identities are explicitly granted Rivergate roles. Once the OIDC administrator handoff is recorded, normal local login is disabled. OIDC identities can be disabled/re-enabled through an audited API; disabling revokes sessions/tokens and cannot remove the last active OIDC system administrator. `cmd/recovery-admin` permits explicit operator activation for 15 minutes by default and one hour maximum; expiry is enforced using PostgreSQL time. Activation/use/deactivation events are audited, and recovery sessions/tokens are revoked on deactivation.
- **Authorization and tenants:** tenant identity, organization membership and policy-binding schema; audited organization creation and membership assignment; default-deny action rules for owner, admin, developer, secret reader, auditor, operator and system administrator. Active identity, membership and organization state are checked with the policy binding. A system administrator does not receive secret-value read permission from that role.
- **Audit integration:** authentication/session/bootstrap, organization membership and key creation mutations append audit records in their PostgreSQL transactions. The prior Phase 2 audit foundation remains append-only, hash-chained and periodically signed with a separately protected Ed25519 key. Secret read gate semantics remain fail-closed under ADR-0006.
- **Configuration and local operation:** OIDC settings and encrypted client secret are stored in PostgreSQL; the root key used to wrap the DEK remains in protected local key custody. Startup environment-based OIDC configuration has been removed. The [development operations guide](../../../rivergate-deployment/docs/operations/development.md) describes the new local bootstrap and Keycloak flow.

## Explicit limits

Phase 3 now provides the secret metadata and value API; it is not a Phase 2 security primitive. Phase 5 adds browser sign-in and API-backed administration workflows; developer-reported tests, lint, build and Compose checks passed, while manual workflow review remains open. The developer reported Phase 6 automated checks passing on 2026-12-04. Root/organization rewrap and static-secret schedule requests are implemented; manual recovery exercises remain open. Machine identities, external HSM adapters, DEK-compromise re-encryption, external checkpoint export/WORM adapter, production database role separation/RLS, and distributed authentication rate limiting are not implemented. Root AWS/GCP/Azure adapters are present but account and recovery validation remains open. Key backup, recovery, compromise and rotation sequences are documented in [key lifecycle procedures](key-lifecycle.md). Local file custody is not equivalent to HSM custody. Hash chaining alone does not guarantee immutability. There is no secret-read audit bypass. Recovery activation is implemented but has not yet been manually exercised or independently reviewed; alert delivery is not implemented.

## Key procedure review

- **Key and identity bootstrap:** root generation is explicit and refuses replacement; API/worker startup fails if the configured root keyring is missing or unsafe. Root key files are outside PostgreSQL/Redis and checked for effective-user ownership and owner-only permissions. Local administrator bootstrap writes credentials only to a new owner-only file; the superseded OIDC-claim token path is removed.
- **Backup and restore:** a PostgreSQL backup alone is insufficient. Operators must preserve the exact root-key versions and audit signing key through separate protected recovery paths, then verify them in an isolated restore before traffic is served. No automated backup or recovery workflow exists.
- **Compromise:** response procedures preserve old key material until reachable child keys have been rewrapped and verified, then require rotation of the actual application credentials if plaintext may have escaped. Rewrapping cannot revoke copied plaintext or keys. No automated quarantine or rewrap workflow exists.
- **Rotation at Phase 2 closeout:** the initial service only created active organization/project keys and unwrapped existing keys. Phase 6 later added resumable project-key rotation and DEK rewrap under ADR-0010 and has added PostgreSQL dynamic credential renewal/expiry under ADR-0011. Root and organization key rotation, DEK compromise re-encryption, key retirement, and scheduled rotation of stored static secret values remain unsupported.

This procedure review confirms the custody and failure boundaries are documented. Production use remains gated on an exercised recovery/rotation plan and independent security review.

## Verification evidence and remaining review gate

Developer-run verification reported on 2026-12-04 passed:

- `make test`: Go unit tests and dashboard tests.
- `make test-integration`: PostgreSQL and Redis integration suite, including audit chain/checkpoint, key hierarchy and identity/tenant authorization.
- `make lint`: `go vet` and dashboard ESLint.
- `make build`: Go services and dashboard production build.
- `make -C ../rivergate-deployment config`: Compose configuration validation.

The implementation agent reran `make test`, `make lint`, `make build`, and the isolated PostgreSQL/Redis integration suite on 2026-12-05; all passed. The suite still uses synthetic OIDC claims and does not replace the disposable bootstrap-to-provider OIDC/recovery smoke or an independent security review.

The identity integration suite uses synthetic OIDC claims and a disposable system-role fixture. It does not exercise the retired one-time-token path or the new local bootstrap/recovery flow. A bootstrap-to-configured-provider OIDC smoke still needs a disposable database/provider. Independent reviewers should inspect OIDC/session/CSRF handling, bootstrap issuance and recovery limits, key custody and loss response, crypto/AAD contracts, tenant role decisions and query scopes, audit transaction behavior, plus backup/recovery/compromise/rotation runbooks.

The user explicitly authorized Phase 3 implementation before the independent security review and bootstrap/OIDC operational smoke exercise. Those checks remain gates before broader rollout. Every secret-value read must authorize first and must not return bytes unless its durable audit success event commits.

## Design records

- [ADR-0002: Envelope encryption](../decisions/0002-envelope-encryption.md)
- [ADR-0003: Key custody and bootstrap](../decisions/0003-key-custody-and-bootstrap.md)
- [ADR-0005: Tenant isolation and key scope](../decisions/0005-tenant-isolation.md)
- [ADR-0006: Audit integrity and fail-closed reads](../decisions/0006-audit-integrity.md)
- [ADR-0008: Human authentication and bootstrap administrator](../decisions/0008-human-authentication.md)
