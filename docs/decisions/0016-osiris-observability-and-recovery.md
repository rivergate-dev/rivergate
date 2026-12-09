# ADR-0016: OSIRIS — Observability, Backup & Disaster Recovery

- **Status:** Product scope approved by owner on 2026-12-06; first recovery implementation accepted
- **Date:** 2026-12-06

## Context

OSIRIS owns Rivergate platform observability and recovery. Its observability capability includes metrics, logs, traces, health dashboards and alerts for Rivergate's API, worker, ANUBIS and HORUS services. Its recovery capability covers backup, disaster recovery, restoration and key recovery for Rivergate's own state. OSIRIS does not monitor customer applications or replace ANUBIS's durable secret-access audit chain.

The OSIRIS dashboard and Prometheus/OpenTelemetry exporters are implemented. The first recovery increment adds encrypted local-filesystem PostgreSQL/configuration backups, a durable catalog and job queue, manifest/file integrity checks, retention, and an isolated restore exercise. Root-key and audit signing-key material remains out of band. A PostgreSQL backup without the corresponding external root-key versions and audit signing keys is not a recoverable Rivergate backup.

## Proposed recovery contract

1. **Define the protected set.** A deployment recovery point records the PostgreSQL backup/WAL position, schema and application version, key identifiers/versions required to decrypt the selected state, audit checkpoint verification metadata, and references to separately stored root-key and audit-signing-key recovery material. Do not put plaintext keys in the database or backup archive.
2. **Keep key custody separate.** Encrypt and access-control database backups. Preserve root-key versions and audit signing keys through independently protected operator-controlled recovery paths. OSIRIS may inventory fingerprints and recovery-copy status; it must not export private key bytes or silently create an unsafe second copy.
3. **Verify before declaring recoverable.** Restore into an isolated environment first. Verify schema/migration compatibility, required key availability, representative secret-envelope decryption, audit-chain/checkpoint integrity, and service startup. A successful backup job alone is not proof of recoverability.
4. **Make production restoration explicit.** Separate rehearsal from production restore. Require an authorized operator, explicit target and restore point, pre-restore backup where possible, durable audit records, and a clear traffic cutover decision. Never overwrite a live database on a background job's behalf.
5. **Report real status.** The authenticated OSIRIS dashboard may show backup freshness, backup/verification failures, required key-copy inventory and last successful isolated restore. Missing or stale signals must be unknown/unavailable, never a green healthy state. Alert delivery uses configured Rivergate/Prometheus integrations and must not expose key material.
6. **Bound the product boundary.** OSIRIS protects Rivergate platform state and recovery dependencies. Backing up arbitrary customer applications or replacing their infrastructure backup product is outside this scope.

## Security and recovery invariants

- Tenant and deployment ownership are enforced on all recovery metadata and actions; deployment-wide restore is system-administrator-only and durably audited.
- Backup encryption, backup storage credentials and root-key recovery access use separate security boundaries where supported.
- Retention is explicit and non-destructive by default. Do not retire a key version while retained backups or restore points may need it.
- Restore rehearsals run isolated from production credentials, networks and traffic until verification is complete.
- Logs and telemetry contain no backup credentials, secret values, plaintext keys or raw private-key material.
- Recovery documentation states that loss of required key material can make ciphertext permanently unrecoverable.

## Version 1 decisions and remaining deployment work

- The first supported PostgreSQL mechanism is `pg_dump` custom format with chunked AES-256-GCM encryption; the first storage adapter is a permission-checked local persistent directory. Operators must replicate encrypted files and authenticated manifests to a separate failure domain.
- A 32-byte backup key is independently configured as a protected file. One configured key is supported per deployment; retain old key files until all backups encrypted under their fingerprints expire.
- Scheduled backup cadence and retention are deployment settings. Operators still define RPO/RTO, geography, storage immutability, and custody/quorum responsibilities.
- Restore exercises require a separate empty `rivergate_restore_*` database and verify schema, sample key unwrap, secret-envelope authentication, audit chains and checkpoints. Production restore and traffic cutover remain explicit external operator actions.
- Backup request and worker completion events are appended to the Rivergate system audit chain. Dashboard freshness/failure alerts are available; notification delivery remains a Prometheus/Alertmanager integration.

## Consequences

OSIRIS provides both live platform telemetry and the first configured backup/restore workflows. Its recovery point is not declared recoverable until required external key custody is available and an isolated restore exercise passes. The [disaster recovery architecture](../architecture/disaster-recovery.md) and [operations guide](../operations/osiris-recovery.md) describe the implementation boundary and operator requirements.
