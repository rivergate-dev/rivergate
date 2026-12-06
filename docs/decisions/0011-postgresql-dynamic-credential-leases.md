# ADR-0011: PostgreSQL dynamic credential leases

**Status:** Accepted for the first Phase 6 provider increment. The developer reported automated checks passing on 2026-12-04. Disposable target/recovery exercises and independent security review remain pending. Customer-facing KMS APIs are approved ANUBIS scope but are not part of this provider decision.

## Context

ANUBIS needs provider-backed, short-lived credentials with explicit expiration, immediate revocation, retry behavior, and audit evidence. PostgreSQL is the first integration. The external database is not part of Rivergate's PostgreSQL transaction, so a provider operation can succeed while its result or Rivergate's finalization fails.

## Decision

- Implement a provider interface inside the existing `internal/dynamiccredentials` package. Keep the PostgreSQL adapter in `internal/dynamiccredentials/postgres`; keep Rivergate's SQL migration and API composition in their current modules.
- The first adapter creates a generated `rg_<lease-id>` login role that inherits one DBA-selected, non-login base role. The dedicated provider login can invoke only security-definer functions installed on that target; it cannot issue arbitrary role-management SQL.
- Provider DSNs are encrypted with a random data key. The data key is wrapped by the organization's active KEK; the provider row stores only the organization key reference, wrapped data key, authenticated ciphertext, and target metadata.
- Generate a fresh 256-bit password per issue or renewal. Never persist the password in Rivergate's PostgreSQL, Redis, lease rows, logs or audit events. Return it once, after the lease state and success audit event commit together.
- Use a one-hour default and 24-hour hard maximum. The target login uses SCRAM password authentication and PostgreSQL `VALID UNTIL`. The Rivergate worker durably polls PostgreSQL, disables expired roles, clears passwords, terminates sessions and retries failures with capped exponential backoff.
- Require an idempotency key for issue, renewal and revocation. Persist only a SHA-256 key hash and request fingerprint. A repeated key must not create another credential. Because Rivergate does not persist response passwords, a lost successful response cannot be replayed; the caller must inspect lease metadata and create a new lease or renew with a new key.
- Store lease/job state in PostgreSQL. Redis is not an authority or dependency for expiry/revocation correctness. All state transitions and their corresponding audit events must commit in one transaction. If an audit event cannot commit, do not return a credential or claim a completed operation.
- Require every provider DSN's exact `host:port` to match the operator-controlled `DYNAMIC_CREDENTIAL_ALLOWED_TARGETS` list; reject wildcards. Require verified TLS outside development/test. Operators must also restrict API/worker network egress and control DNS because a hostname allowlist alone cannot constrain where DNS resolves. Reject targets whose reported PostgreSQL settings permit bind-parameter or statement logging, whose pgaudit configuration records provider calls, or whose password hashing is not SCRAM. Operators must review external log collection and authentication rules before registration.

## Consequences

The PostgreSQL API supports provider registration/listing, issue, lease metadata, renew, revoke, scheduled expiry, worker recovery and durable audit. The provider setup is target-DBA work and is documented in [the PostgreSQL provider guide](../operations/postgres-dynamic-credential-provider.md). Expiration prevents new password authentication only where the target's `pg_hba.conf` uses SCRAM for these generated accounts; current sessions are terminated when the worker processes revocation. A stopped worker can delay session termination, so the target and worker must be monitored.

This decision does not define DEK-compromise re-encryption, additional credential providers, customer-facing KMS APIs, external WORM export, or guarantees against a malicious target DBA. Each additional provider or customer-facing KMS operation requires its own threat review and authorization design. The approved customer-facing KMS scope has a separate API/security design milestone.

## Verification required

The developer reported automated checks passing on 2026-12-04. Before calling the provider production-ready, run the local target smoke in the provider guide; test issuance, renewal, manual revoke, automatic expiry, worker restart/retry, audit-store failure, log redaction, SCRAM-only login, and current-session termination. Review the security-definer SQL and target logging/authentication configuration independently. Record evidence and findings before closing Phase 6.
