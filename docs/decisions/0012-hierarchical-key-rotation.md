# ADR-0012: Root and organization key rotation

**Status:** Accepted for internal key lifecycle operations. Administrators initiate root rotation with the `root-key-rotate` command; organization KEK rotation is available to authorized organization key managers. Automatic secret value rotation is not defined by this decision.

## Context

Rivergate stores only wrapped root children in PostgreSQL. Organization KEKs wrap project keys and selected organization-owned provider configuration keys. Project keys wrap per-version DEKs. Root and organization key rotation must preserve decryptability while work runs in bounded, recoverable transactions. A root key switch also affects OIDC client configuration and short-lived OIDC flows held in Redis.

## Decision

- Pin each deployment to a database-recorded active root key ID/version. API and worker startup fail if the configured local root does not match this state. Key-writing paths verify the same reference before wrapping new persistent children.
- Root rotation requires an operator to back up the existing root directory, generate and back up a new immutable root version, stop API and worker, and run the audited root rotation CLI with the new version active. The command records the new deployment root and creates a durable job. API and worker restart with the new keyring and process bounded batches.
- Root rewrapping covers all non-revoked organization KEKs and the persisted OIDC client-secret DEK. Ephemeral OIDC flow envelopes remain encrypted under their original root key until their maximum ten-minute lifetime expires. Old root files must remain available throughout rewrap and until documented backup and recovery retention permits retirement.
- Organization KEK rotation creates a new active KEK, retains the previous version, and durably rewraps every non-revoked project key and dynamic-provider configuration DEK that references the old KEK. Secret ciphertext and per-version DEKs do not change.
- Project-key creation, project-key rotation, organization key rotation and provider configuration registration coordinate on the organization key scope. New writes cannot continue wrapping under a stale active KEK during rotation.
- Rewrap job progress and each progress/complete audit event commit together. Workers process bounded batches and resume after restart. Key material remains transient and is cleared after use.
- Retained versions are never automatically deleted. Key retirement or compromise response requires verified backups, recovery evidence, and a separate reviewed procedure.

## Consequences

Root rotation is an operator maintenance window because old API/worker processes must be stopped before the root pointer changes. New startup validation prevents mismatched versions from serving. Organization and root jobs can be monitored through durable database records; organization rotation also has authenticated API status routes. The original root key may still be needed by short-lived Redis OIDC flows and backup snapshots even after the database job completes.

This decision does not rotate plaintext static credentials in external systems, define customer-facing KMS APIs, support HSM custody, or authorize deleting old key material. Those require separate operational and product designs.

## Verification required

The developer reported unit/integration, lint, build and Compose checks passing on 2026-12-04. Manually exercise organization rewrap and root rotation with disposable keys. Verify old and new project-key decrypt paths, provider configuration loading, OIDC login across the key switch, worker restart recovery, audit chains, backup restoration, and failure behavior when a required old key is unavailable. Keep old root backups until the recovery window closes.
