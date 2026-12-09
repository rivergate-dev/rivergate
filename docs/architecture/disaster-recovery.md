# Disaster recovery architecture

This is the platform backup and recovery contract for Rivergate's own state. It is separate from OSIRIS organization observability.

**Status:** The first local-filesystem backup, authenticated manifest, job catalog, integrity verification and isolated restore-exercise workflow are implemented. The dashboard is system-admin-only. Cloud/object-store orchestration, automated external replication, key-material custody automation, notification delivery, and production traffic cutover remain deployment responsibilities. Customer-specific RPO/RTO targets must be defined before production.

The operational configuration and restore procedures are in [platform recovery operations](../operations/platform-recovery.md).

## Recoverable state

PostgreSQL contains tenant and identity metadata, encrypted secret-version envelopes, wrapped organization/project keys, key references, policies, audit records and checkpoints. The recovery catalog and jobs live in the `platform_*` recovery tables. Redis contains short-lived OIDC flow state; it is not a backup source for durable data. Local root-key versions and audit checkpoint signing-key versions are held outside PostgreSQL and Redis. A database backup without the required local root/provider keys and signing trust material is incomplete.

The current worker uses `pg_dump` custom format, encrypts its output as independently authenticated AES-256-GCM chunks, and writes an HMAC-authenticated manifest. A separate encrypted configuration snapshot excludes database and Redis passwords and includes only their file paths. The backup key is a dedicated 32-byte secret file, independent from ANUBIS root keys. The catalog records key IDs and versions, schema version, checkpoint signer IDs, and protected data counts without tenant identifiers. Files are written to a permission-checked local directory and retention is applied after a successful backup. Replication to an independent storage failure domain remains required for disaster recovery.

Restore tests require a configured `rivergate_restore_*` database and an empty-target check. The worker verifies archive integrity before restoring and validates schema compatibility, sample key unwrapping and secret-envelope authentication, audit chains, and signed checkpoints. It never targets the configured source database. Production restore and traffic cutover remain explicit operator actions.

The hierarchy is root key → organization KEK → project encryption key → unique per-version DEK → ciphertext. Organization and project keys are persisted only in wrapped form. The separately protected audit signing key is not derived from or reused as a data-encryption key. Kubernetes CRDs and target Secrets require a separate cluster recovery plan; target Secret backups contain sensitive plaintext.

## Backup and custody requirements

- **PostgreSQL:** encrypted base backups plus continuous WAL/PITR where required; capture schema/migration version, restore point, and key IDs/versions in a manifest. Protect backup encryption keys independently.
- **Local root keys:** maintain versioned, access-controlled recovery copies outside the database backup domain. Use a documented operator-controlled copy ceremony, separate storage/account/location, least privilege and any required quorum controls. Record key IDs/fingerprints, not key material, in the backup manifest. Never place the root key in the same backup archive as the DB or in the same unprotected storage boundary.
- **Provider state:** for future KMS/HSM adapters, preserve key IDs, versions, policy/configuration, administrative recovery contacts and provider-native recovery settings. A provider key deleted or disabled may make all child records inaccessible.
- **Audit signing keys:** back up or recover signing key versions independently from data-encryption root keys. Preserve public verification keys and exported signed checkpoints outside the Rivergate database. A checkpoint stored only in the database cannot prove that the entire checkpoint tail was not deleted.
- **Configuration:** preserve non-secret deployment/config versions and key references separately from secret material. Protect provider credentials through the external secret system.
- **Redis:** current short-lived OIDC state is disposable and users can restart authentication. Durable queue recovery will be specified when job/outbox processing is implemented.
- **Kubernetes:** back up CRDs and deployment configuration; Kubernetes Secret backup is plaintext-sensitive and must be encrypted, access-controlled and retention-bounded.

Backups and key recovery copies must have separate access controls, integrity verification, retention and restore procedures. Operators must test recovering both the database and keys together. Store sanitized restore exercise metadata in the recovery catalog and export evidence outside the same failure domain.

## Restore sequence

1. Declare incident, suspend key destruction, retention purges, and rotation jobs that could complicate recovery; preserve forensic evidence and establish a trusted recovery environment.
2. Restore exact required local root-key versions or establish external provider access and key versions. Confirm signing-key/public-verification-key availability for audit validation. Do not restore keys into application images or logs.
3. Restore PostgreSQL into an isolated environment and verify integrity, schema/migration level, backup manifest, key IDs and organization/project key record counts.
4. Verify key hierarchy on a sample across organizations and projects: root unwraps organization KEKs; organization KEKs unwrap project keys; project keys unwrap DEKs; AES-GCM tags and AAD validate. Never expose traffic until this passes.
5. Verify audit chains against the latest independently retained signed checkpoints. Report missing, altered or uncheckpointed ranges; do not silently reset or regenerate the chain. Re-establish checkpoint signing access separately.
6. Restore/rotate identity-provider and service credentials. Revoke credentials suspected compromised in the incident.
7. Recreate Redis connectivity; outstanding OIDC login attempts can be restarted.
8. The current worker can resume signed audit checkpoint processing. A future job runner must add paused/reconciliation behavior before that architecture applies.
9. Restore API and dashboard connectivity and validate authentication and secret access in an isolated environment before broad traffic resumes.
10. Record actual recovery point/time, integrity results, key versions restored, data gaps, and customer/operator notifications.

## Key loss

If a required root key version is permanently lost and no valid recovery copy/provider path exists, child organization/project keys and their ciphertext may be unrecoverable. If an organization KEK is lost, affected projects may be unrecoverable; if a project key is lost, that project's wrapped DEKs may be unrecoverable. This is not solved by restoring PostgreSQL. A backup is not declared recoverable until the key hierarchy and representative secret envelopes decrypt in an isolated restore exercise.

## Key compromise and containment

1. Identify compromised key scope/version and whether an attacker could also access application memory, key files, provider credentials, DB backups or signing keys.
2. Restrict/disable affected key use while preserving evidence. Avoid deleting old versions until recovery, forensics and rewrap scope are understood.
3. Establish a new trusted key version through a controlled ceremony. If root is compromised, assume every child key accessible to that root may be exposed; if organization/project is compromised, scope analysis accordingly.
4. Rewrap affected child keys under the new parent key. This protects current database representation but does not revoke copies or undo previous plaintext disclosure.
5. If DEKs or ciphertext/plaintext may have been exposed, re-encrypt affected logical secret versions with fresh DEKs and new immutable envelope revisions. Preserve logical version history and audit the migration.
6. Rotate actual passwords, API tokens, certificates and dynamic provider credentials whose values may have been exposed. Key rotation alone does not rotate the credentials stored as secret values.
7. Rotate/replace audit signing keys separately if affected; verify all signed checkpoints with unaffected public keys or alternate trusted records. Export new checkpoints to an independent sink.
8. Validate all rewrap/re-encryption counts, samples, permissions, audit evidence and restore points before declaring containment complete.

## Verification and targets

Before production claims, deployments must define and publish RPO, RTO, backup retention, geographic scope, failover ownership, key recovery custodians, checkpoint cadence, external checkpoint destination, and customer/operator responsibilities. The repository does not yet automate or demonstrate scheduled full restores. Perform and record isolated exercises covering database restore, local/provider key recovery and audit checkpoint verification. A backup job marked successful is not sufficient evidence; independent review is required before production claims.
