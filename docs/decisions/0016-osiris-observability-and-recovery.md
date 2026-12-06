# ADR-0016: OSIRIS observability and recovery

- **Status:** Product scope approved by owner on 2026-12-06; recovery contract proposed
- **Date:** 2026-12-06

## Context

OSIRIS owns Rivergate platform observability and recovery. Its observability capability includes metrics, logs, traces, health dashboards and alerts for Rivergate's API, worker, ANUBIS and HORUS services. Its recovery capability covers backup, disaster recovery, restoration and key recovery for Rivergate's own state. OSIRIS does not monitor customer applications or replace ANUBIS's durable secret-access audit chain.

The current OSIRIS observability dashboard and Prometheus/OpenTelemetry exporters are implemented. Backup automation, a recovery catalog, guided restoration and key recovery workflows are not. A PostgreSQL backup without the corresponding external root-key versions and audit signing keys is not a recoverable Rivergate backup.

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

## Open decisions before implementation

- Supported PostgreSQL backup mechanisms and object-storage providers, including whether Rivergate orchestrates backups or integrates with operator-managed tooling.
- Manifest format, integrity/signature scheme, encryption envelope and compatibility across application/schema versions.
- Backup retention, immutability, geographic scope, RPO/RTO targets and customer/operator responsibilities.
- Root-key and audit-signing-key recovery ceremonies, quorum/access policy and evidence of recoverability without exposing key bytes to Rivergate.
- Restore authorization, approval, traffic cutover, rollback and failure behavior.
- Which backup freshness and restore events are retained as durable audit records and which alert delivery paths are supported.

## Consequences

OSIRIS observability is the renamed, existing platform telemetry capability. Backup and recovery become part of the same product module, but the automated workflows remain planned until the open storage, custody, retention and restore contracts are resolved and implemented. The existing [disaster recovery architecture](../architecture/disaster-recovery.md) describes current operator recovery requirements.
