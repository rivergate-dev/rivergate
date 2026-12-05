# ADR-0013: Scheduled replacement requests for stored secrets

**Status:** Accepted for the initial internal workflow. General automated checks were developer-reported passing on 2026-12-04; schedule-specific behavior and operator exercise remain unverified.

## Context

Stored values often represent credentials managed by another system. Rivergate cannot safely change those external credentials without a provider-specific contract for authentication, idempotency, retries, revocation and recovery. A timer that merely encrypts the same plaintext again is not credential rotation.

## Decision

- An authorized secret writer may configure an interval from one hour to one year for one existing secret.
- A PostgreSQL-backed worker creates a durable request when the schedule is due. At most one pending request exists for a secret. The schedule advances when the request is committed.
- Requests contain only tenant/secret references, due time, status and completion version metadata. They never contain secret values or credentials.
- A normal secret update that creates an immutable new version completes the pending request in the same transaction as the version and audit event. Rollback does not complete a rotation request. Removing the schedule or soft-deleting the secret cancels pending work.
- This workflow asks a human or separately approved provider integration to rotate the external credential and publish the new value. It does not generate a replacement, mutate the external system, or assert that the actual credential changed.
- Provider-specific automatic rotation needs a separate design covering target authentication, least privilege, idempotency, retry, rollback and incident recovery.

## Consequences

The schedule provides durable due-state and audit evidence without pretending to rotate credentials outside Rivergate. Teams must act on pending requests; delivery notifications are not included. A pending request remains visible until a new version is published or the schedule/secret is removed.

## Verification required

The developer reported the general unit/integration, lint, build and Compose checks passing on 2026-12-04. The dedicated integration test for due request creation, duplicate suppression on a repeated scheduler pass, and audit-chain integrity passed against an isolated PostgreSQL instance on 2026-12-05. The manual workflow remains: publish a replacement version and verify request completion/audit atomicity; verify rollback does not complete a request, policy removal cancels it, and deleted secrets stop scheduling. The separate operational exercise must also verify worker restart behavior.
