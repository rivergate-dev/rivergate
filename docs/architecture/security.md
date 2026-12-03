# Security architecture

**Status:** Phase 0 proposal; threat model to be maintained as features and deployments evolve.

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
| DB snapshot theft | per-version AES-GCM, wrapped DEK, external/separate KEK custody, DB/backups encryption | tamper tests and restore with independent KEK path |
| Redis compromise/loss | no secret/root key payloads, ACL/TLS, TTL, PostgreSQL outbox and job source | Redis failover/loss recovery exercise |
| Token theft/replay | high-entropy, short-lived scoped tokens; hashes at rest; revocation; secure cookie/CSRF controls | token lifecycle and session tests |
| Log/trace leakage | body redaction, allowlisted attributes, no secret payload capture, access controls | sentinel secret leak test in telemetry pipeline |
| KMS/key compromise | least privilege, scoped key refs, separation of duties, alerting, emergency rewrap/revoke plan | access policy review and key compromise runbook |
| Operator abuse | explicit audited break-glass roles, one-time bootstrap, least privilege, immutable release artifacts | administrative audit tests and release provenance |
| Malicious rotation retry | durable state machine, idempotency keys, provider reconciliation | duplicate/crash/provider-timeout scenarios |
| Kubernetes secret exposure | workload identity, namespaced RBAC, target policy, at-rest encryption in cluster | operator RBAC review and cluster integration tests |

## Authentication and authorization

Backend authorization is mandatory for every protected operation, including background jobs and operator sync. Use default-deny roles scoped to organization/project/environment. Separate metadata listing from value retrieval and sensitive administration. Do not authorize solely from roles embedded in stale tokens; include revocation/session versions and policy version in cache constraints. Machine identities use explicit audience and scope. OIDC validates issuer, signature, audience, expiry, nonce and exact redirect URIs.

Browser sessions use TLS-only secure cookies, HttpOnly, SameSite and CSRF defense for mutations. Avoid storing bearer tokens in web storage. CLI/device flows should use short-lived tokens and explicit revocation. Rate-limit login, token minting, secret reads and expensive crypto/provider operations. Return non-enumerating errors across tenant boundaries.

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

Authorization denials and failed authentication are audit events with safe reason codes. Secret retrieval must have a durable audit record before plaintext is released; otherwise fail closed. Audit and business mutations should commit atomically when both are in PostgreSQL. Audit writers are append-only to runtime role; privileged retention/export is separately controlled. Define tamper-evidence and retention in ADR-0006 before coding.

## Incident response and abuse cases

Prepare runbooks for leaked machine token, suspected DB exfiltration, KMS compromise, malicious insider, audit integrity failure, Redis outage, corrupted ciphertext, failed key rotation and lost key material. Revoke sessions/tokens and disable affected integrations; preserve forensic metadata without copying secret content into tickets. Key compromise may require re-encryption and credential rotation; key loss may be unrecoverable. Recovery runbooks and customer responsibilities must state this plainly.

## Phase 2 security gates

Before core secret release: independent review of key custody and bootstrap; crypto implementation review; authorization matrix; tenant-isolation test plan; API/body logging review; audit failure semantics; threat model review; backup/restore with key recovery; secure defaults. Do not claim production-ready or quantum-safe based on interface presence or unit tests alone.
