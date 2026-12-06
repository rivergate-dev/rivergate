# Security architecture

**Status:** Revised Phase 0 architecture with Phase 2 implementation mapped below. Independent security review remains a Phase 2 exit requirement; this document is not a certification.

## Security objectives

1. Prevent unauthorized secret disclosure and cross-tenant access.
2. Protect confidentiality and integrity of stored secret versions and wrapped DEKs.
3. Ensure secret-value access is attributable and audit failures cannot be silently ignored.
4. Limit blast radius of an API, worker, DB, Redis, KMS, dashboard, or Kubernetes compromise.
5. Support safe rotation, backup recovery, upgrades, and operational response.

## Assets and adversaries

Assets: secret values; KEKs/provider credentials; DEKs/wrapped DEKs; identity tokens/sessions; authorization policies; audit evidence; rotation credentials; backups; Kubernetes synchronized secrets; deployment configuration.

Threat actors include external unauthenticated users, authenticated users exceeding scope, compromised workloads, malicious/compromised tenant admins, database or Redis operators, compromised Rivergate processes, malicious dependencies/build artifacts, cloud/KMS administrators, and Kubernetes cluster principals. Assume network attackers can observe/modify unprotected traffic and callers can replay requests. Encryption at rest does not defend against a compromised authorized process that can decrypt values.

## Control map

| Threat | Primary controls | Required evidence |
|---|---|---|
| Cross-tenant reads/writes | policy check plus tenant-scoped SQL predicates and composite FKs; optional RLS defense | negative tests for every API/query family; review app DB role |
| Unauthorized secret read | distinct read-value permission, exact resource authorization, short-lived auth, audit-before-disclosure, rate limits | API auth tests and audit outage behavior |
| DB snapshot theft | per-version AES-GCM, layered root → organization KEK → project key → DEK wrapping, DB/backups encryption | tamper tests and restore with independent root-key recovery path |
| Redis compromise/loss | no secret/root key payloads, ACL/TLS, TTL, PostgreSQL outbox and job source | Redis failover/loss recovery exercise |
| Token theft/replay | high-entropy expiring user-bound API tokens; hashes at rest; immediate revocation; secure cookie/CSRF controls | token lifecycle and session tests |
| Log/trace leakage | body redaction, allowlisted attributes, no secret payload capture, access controls | sentinel secret leak test in telemetry pipeline |
| Root/org/project key compromise | scoped hierarchy and permissions, separate key versions, alerting, quarantine, rewrap/re-encrypt and credential rotation procedures | key-compromise exercise and independent recovery validation |
| Audit history rewrite | append-only DB role, canonical hash chain, separately protected signing keys, signed external checkpoints; optional WORM archive | checkpoint verification against a separately retained copy; do not infer immutability from a DB-only chain |
| Operator abuse | explicit audited local bootstrap and identity handoff, least privilege, immutable release artifacts; any emergency-access mode needs a separate security decision | administrative audit tests and release provenance |
| Malicious rotation retry | durable state machine, idempotency keys, provider reconciliation | duplicate/crash/provider-timeout scenarios |
| Kubernetes secret exposure | workload identity, namespaced RBAC, target policy, at-rest encryption in cluster | operator RBAC review and cluster integration tests |

## Authentication and authorization

Backend authorization is mandatory for every protected operation, including background jobs and workload delivery. The default-deny policy package uses roles scoped to organization/project/environment/secret, with project permissions inherited by child environments and secrets and environment permissions inherited by secrets. It distinguishes metadata from value retrieval and sensitive administration; the system administrator role only grants identity/bootstrap administration and does not grant secret-value reads by itself. API routes enforce identity, CSRF for cookie-authenticated mutations, tenant path constraints, scoped permissions, and the ADR-0006 audit gate. OIDC validates issuer, signature, audience, expiry, nonce and the configured redirect host/path. Phase 4 personal API tokens map to the owning human principal and inherit that principal's current policies. Kubernetes workloads already use separate machine-kind principals mapped from an exact configured cluster/namespace/ServiceAccount identity. ADR-0014 extends this product model to cloud-hosted workloads through provider-specific identity proofs; it is not yet implemented. Workload tokens are short-lived and can use only operations allowed by scoped Rivergate policies. The `machine` organization membership grants no actions; administrators assign workload access with explicit scoped policy bindings.

Browser sessions use HttpOnly, SameSite cookies, Secure in production, and CSRF defense for mutations. Avoid storing bearer tokens in web storage. PostgreSQL stores only session, CSRF, personal API token and workload token verifiers; OIDC flow material in Redis is TTL-bounded, single-use, browser-bound and encrypted with the root-key provider. Personal API tokens expire within 90 days, are shown once, can be revoked by their owner, and are issued/revoked only with a browser session and CSRF validation. Workload tokens expire after five minutes and are returned only after their exchange audit commits. Return non-enumerating errors across tenant boundaries.

## Secure handling requirements

- Secret values only in request/response bodies for value endpoints; never URL, headers, logs, traces, metrics, audit, Redis, or error messages.
- Encrypt before persistence, and decrypt only after authorization. APIs returning values disable caches.
- Add request body size, decompression, timeout and pagination limits.
- Use parameterized SQL, strict validation and output encoding. Apply CSP and secure frontend headers.
- Do not expose debug/pprof endpoints outside an authenticated administrative network. Restrict shell, ptrace, core dumps and crash uploads.
- Use TLS for client, database, Redis and key-provider connections in production; validate certificates.
- Pin/review dependency updates, use reproducible builds, SBOM and signed release artifacts in the production phase.
- Separate migration DB credentials from runtime credentials; runtime role cannot alter schema or bypass RLS.
- Keep security telemetry and audit storage access distinct from ordinary operators.

## Audit policy

Security events include authentication success/failure, secret value read, metadata changes, version create/rollback/delete, policy/member/token changes, key lifecycle, rotation and dynamic lease issue/revoke, operator sync, recovery and administrative actions. Events include actor/type, organization, action, stable resource identifier, outcome, timestamp, source/request/correlation metadata and schema version. Do not include secret values, credentials, request/response bodies, private key material or raw tokens.

Authorization denials and failed authentication are audit events with safe reason codes. Secret retrieval fails closed if its durable success event cannot be committed; no secret material is returned during an audit outage. There is no secret-read audit bypass. Local authentication recovery is governed by ADR-0008: only an out-of-band `recovery-admin` CLI action can activate it after OIDC-admin handoff, for 15 minutes by default and at most one hour. Activation, recovery login/use and deactivation are durably audited. Manual verification and independent review are pending. Audit and business mutations should commit atomically when both are in PostgreSQL. Audit rows currently have mutation-rejecting triggers, but production runtime-role grants and privileged retention/export controls remain deployment work. Events are chained per organization; periodically signed checkpoints use keys and access controls separate from data-encryption keys. Export checkpoint copies independently; optional WORM storage can retain them and audit exports. Hash chaining alone does not guarantee immutability. See the [audit engine design](audit.md) and [ADR-0006](../decisions/0006-audit-integrity.md).

## Incident response and abuse cases

Prepare runbooks for leaked machine token, suspected DB exfiltration, root/org/project key compromise, audit signature/checkpoint failure, malicious insider, Redis outage, corrupted ciphertext, failed key rotation and lost key material. Revoke sessions/tokens and disable affected integrations; preserve forensic metadata without copying secret content into tickets. Root key compromise can expose all organization/project key records accessible to that root. Organization KEK compromise is scoped to that organization's project keys; project key compromise is scoped to that project's DEKs, subject to what the attacker can unwrap. Rewrap protects future storage after containment but does not undo plaintext or keys already copied. Affected actual credentials may need rotation. Key loss may be unrecoverable. Recovery runbooks and customer responsibilities must state this plainly.

## Phase 2 security evidence and Phase 3 limits

Phase 2 implementation and developer verification are recorded in the [security closeout](phase-2-security-foundation.md). Phase 3 core implementation and its limits are documented in [the secrets API contract](secrets-api.md); developer-reported test, lint, build and Compose checks passed. Phase 4 personal token design is recorded in [ADR-0009](../decisions/0009-personal-api-tokens.md). Independent machine identities, distributed rate limiting, DEK-compromise re-encryption, retention/purge, external WORM/checkpoint export, and production database grants/RLS remain future work. Root/organization rotation and static-secret replacement-request code is documented in [key lifecycle](key-lifecycle.md), [ADR-0012](../decisions/0012-hierarchical-key-rotation.md) and [ADR-0013](../decisions/0013-static-secret-rotation-schedules.md). The developer reported Phase 6 automated checks passing; manual root/org, schedule, provider-target/recovery and worker-restart exercises remain open. Independent security review and a disposable OIDC/bootstrap operational smoke exercise remain gates before broader rollout. Do not claim production readiness or quantum safety based on interfaces or tests alone.
