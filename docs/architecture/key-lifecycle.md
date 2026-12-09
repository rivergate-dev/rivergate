# Key lifecycle, custody and recovery procedures

**Status:** Phase 6 contains project, organization and root rewrap workflows, customer-managed project KMS keys, local/AWS/GCP/Azure root providers, PostgreSQL and Redis dynamic credential providers, and a worker-backed schedule for requesting replacement static secret versions. Existing automated checks were developer-reported passing on 2026-12-04; the new adapters have only been build-checked. Manual cloud-account, rotation, recovery, provider-target and restart exercises remain pending, as does independent security review. Redis expiry depends on worker-side user deletion. DEK-compromise re-encryption and automatic retirement remain open.

## Hierarchy and separation

```text
Rivergate local root key (initial provider; outside PostgreSQL/Redis)
  └── organization KEK (wrapped under root)
       └── project encryption key (wrapped under organization KEK)
            └── unique DEK per logical secret version/envelope revision
                 └── AES-256-GCM ciphertext

Separate audit signing key (separate provider key policy/key ID)
  └── signs periodic audit chain checkpoints
```

The local root key protects organization KEKs. Organization KEKs wrap project keys. Project keys wrap each secret version's DEK. Root/org/project keys and DEKs have explicit IDs and versions. Wrapped child key material and metadata may be stored in PostgreSQL; plaintext root, KEK, project-key, and DEK bytes are never persisted there or in Redis. The audit signing key is not derived from or reused as any data-encryption key.

Customer-managed project KMS keys are wrapped by the internal project key hierarchy. The separate root wrapping provider supports local custody and native AWS KMS, Google Cloud KMS and Azure Key Vault adapters. Cloud adapters wrap Rivergate child keys only; they do not receive secret values or data-encryption keys. Provider identity, key references, retained versions, rotation and recovery behavior are described in [external root KMS operations](../operations/external-root-kms.md).

Provision the audit signing key independently from the data root-key file and give it a distinct identity and access policy. If local signing is used initially, store its private key in a separate protected path/volume available only to the audit checkpoint signer role; do not derive it from the data root key. Export the public verification key and key ID to the independent checkpoint archive. Rotation/revocation must preserve historical verification keys for previously signed checkpoints.

## Initial local bootstrap

1. Operator provisions an empty dedicated key directory/volume with ownership restricted to the API/worker service identity and restrictive filesystem permissions. Protect the host/volume with disk encryption and administrative access controls.
2. Run `go run ./cmd/root-keygen --key-dir <protected-directory> --version <n> --activate` under an authorized operator identity. It generates a 256-bit root key version using the OS cryptographic random source. Server startup never creates or replaces a missing key.
3. The command writes a versioned key file atomically with owner-only mode and updates a separate active-version pointer. It refuses key-file symlinks, unsafe root-directory permissions and overwriting an existing version. It prints only the non-secret key ID/version, never key bytes.
4. Create the root key ID/version metadata and initialize organization/project key records. PostgreSQL stores wrapped child key material only.
5. Verify the configured root key ID/version against database metadata and perform a controlled wrap/unwrap self-check before accepting writes. A mismatch or missing version fails closed.
6. Before production secrets are written, make and verify an independent protected recovery copy of the root key version. Record custodian, location, key ID/version, creation date and verification outcome outside the secret database; never record key bytes in that inventory.
7. For replicas, distribute exactly the required active and retained root versions by protected secret/file mount. Do not mount to dashboard, operator, migration jobs or unrelated containers. A replica without required versions fails readiness.

Local key files are plaintext key material at rest unless an additional approved protection layer is implemented. File permissions do not protect against host root, compromised service identity, memory scraping or stolen unencrypted volumes. A passphrase/quorum mechanism is not assumed in this design and requires a separate reviewed decision; unattended startup must not cause operators to embed a passphrase in an image or environment variable.

## Backup procedure

1. Enumerate active and retained root, organization and project key versions, signer key versions, and PostgreSQL backup/PITR range required by the recovery policy.
2. Create the encrypted PostgreSQL backup and manifest, including schema version and key IDs/versions only.
3. Back up local root key versions and independent audit signing key recovery material through separate controlled procedures and storage boundaries. Do not bundle key bytes with the database backup. For future external providers, validate provider-native recovery and deletion protections.
4. Export signed audit checkpoints to the separately administered destination; confirm acknowledgement and retention policy before marking the checkpoint export complete.
5. Verify backup checksums and key-copy recovery in an isolated environment or controlled key ceremony. Record pass/fail and witness metadata, not key material.
6. Retain old key versions until no supported database backup, secret envelope, or audit checkpoint verification requires them. Purge only after a restore exercise proves the retention window has elapsed.

## Normal rotation procedures

All rotations use durable jobs with IDs/cursors only, bounded batches, leases, idempotent compare-and-swap state transitions, progress counts and sanitized errors. A job may be retried safely. It must not carry plaintext secret values or key bytes in Redis. Before rotation, take a verified backup and confirm recovery access to both old and new key versions. A rotation can pause/resume; it does not delete the old key on completion.

### Root key rotation

The root-key rotation command operates on the database's active root ID/version. An operator must first back up the current key directory, generate a new immutable root version with `go run ./cmd/root-keygen --key-dir <protected-dir> --version <n> --activate`, and verify protected recovery copies of both old and new versions. Stop API and worker processes before changing database state. Run `go run ./cmd/root-key-rotate --key-dir <protected-dir> --operator <operator-id>` while the new version is active. This records the new root state and an audited durable rewrap job. Restart API and worker with the keyring containing both versions; startup validates the active reference, and the worker rewraps organization KEKs and the persisted OIDC config DEK in bounded transactions. Use `--job <job-id>` to inspect progress. Keep the old version available for Redis OIDC flows (up to ten minutes), database backups and recovery points. Never automatically delete old key files.

The root key change is not atomically simultaneous with every process. The required maintenance window and stopped API/worker are part of the safety contract. A deployment with stale processes still running is unsupported; do not start the job under live traffic.

### Organization KEK rotation

An organization key manager starts rotation through the authenticated organization key-rotation API. Rivergate creates and activates a fresh organization KEK under the active root, retains the old KEK, and creates an audited durable job. The worker rewraps project keys and dynamic-provider configuration DEKs that reference the prior KEK, leaving secret ciphertext and per-version DEKs unchanged. New project keys and provider configurations use the new active KEK. Check the job status endpoint until completion, then verify secret decryptability and provider configuration loading. Historical wrapping keys remain retained for backup and recovery; retirement is not automated. See [ADR-0012](../decisions/0012-hierarchical-key-rotation.md).

### Project encryption key rotation

The current implementation starts an audited PostgreSQL job from the project security view. It activates a fresh key under the active organization KEK, marks the prior active project key retained, then rewraps historical secret DEKs and customer-managed KMS key versions in batches of 100. Secret and KMS ciphertext, nonces, AAD, logical version IDs and version numbers remain unchanged. Secret and KMS key writes fence against project-key activation so they cannot persist under the prior key after rotation begins. The worker resumes from a durable typed cursor after restart. Each batch and its audit event commit atomically. The API exposes job identifiers and progress only.

Before starting, create and verify a database backup and confirm root-key recovery access. Verify the job reaches `completed`, all historical versions still decrypt, new versions use the new active key, and the audit chain verifies. Previous project-key versions remain retained for restore points; this workflow does not retire or destroy them. See [ADR-0010](../decisions/0010-project-key-rotation-jobs.md). Automated checks were developer-reported passing; the manual recovery exercise remains open.

### Dynamic PostgreSQL credential rotation and expiry

The first provider creates leased PostgreSQL login roles that inherit a selected restricted base role. Renewal replaces the password, terminates existing role sessions, and resets the expiry. Revocation disables login, clears the password, removes the base-role membership, and terminates active sessions. A PostgreSQL-backed worker processes expired leases and retries provider failures. Provider and lease state contains no plaintext generated password; audit events commit with Rivergate state transitions before the API returns a new password. The provider and operational boundaries are defined in [ADR-0011](../decisions/0011-postgresql-dynamic-credential-leases.md) and [the target setup guide](../operations/postgres-dynamic-credential-provider.md). Automated checks were developer-reported passing on 2026-12-04; manual target and recovery tests remain pending.

### Scheduled replacement of stored static values

An authorized secret writer can set a per-secret interval between one hour and one year. The worker creates at most one pending, durable rotation request per secret and appends the due event in the same PostgreSQL transaction. The request contains identifiers and timestamps only. Rivergate does not generate a replacement value or modify an external account. A user or separate provider workflow must change the credential and publish a new secret version with the normal update API; that update completes the pending request and writes a completion audit event atomically. Rollback does not satisfy a due rotation. Deleting a policy or secret cancels pending requests. This schedule is a reminder/work queue, not automatic rotation of credentials outside Rivergate. See [ADR-0013](../decisions/0013-static-secret-rotation-schedules.md).

### DEK rotation / data re-encryption

Parent-key rewrap is preferred for routine KEK/project-key rotation and does not require a new DEK. If a DEK is compromised or the data encryption format must change, decrypt the logical secret version under authorization, generate a fresh DEK and nonce, encrypt to a new immutable envelope revision, verify it, atomically switch the active-envelope pointer, and retain the prior envelope according to incident/backup policy. Never reuse the DEK. Record a distinct audit action and counts; never log plaintext or key bytes. The DEK-compromise workflow is not implemented.

## Failure and rollback

- **Partial batch or worker crash:** the transaction rolls back and releases its row lock; resume from the last committed durable cursor. Already rewrapped records no longer match the old-key query and are skipped safely.
- **New key version unusable:** stop activation, keep old version available, and retry or abandon the new version after accounting for every record wrapped under it.
- **Provider outage/throttling:** pause and retry with bounded backoff; do not mark keys retired or acknowledge incomplete progress.
- **Verification mismatch:** halt the rotation, preserve both key versions/envelopes and backup, raise a security incident, and do not advance active pointers for unverified records.
- **Rollback:** rewrap affected children to the prior still-valid key version in an audited compensating job. A rollback cannot recover a destroyed/lost old key. Do not delete new-version material until all records and backups are accounted for.

## Compromise response

1. Declare incident and identify the highest compromised scope: root, organization KEK, project key, DEK/envelope, or audit signer. Consider process memory, replicas, backups and provider credentials in scope.
2. Restrict key access and preserve forensic evidence. Do not immediately destroy the compromised version if it is needed to rewrap or decrypt records; use incident command approval to balance containment and recovery.
3. Establish a trusted replacement key using a clean operator/provider environment. Rotate access credentials for the compromised host or provider identity.
4. Rewrap child keys under the replacement parent. Rewrap alone does not revoke an attacker's copied keys or plaintext.
5. Re-encrypt values with new DEKs if DEKs/plaintext may have been exposed. Rotate the actual application credentials represented by those values; encrypting a password again does not change that password.
6. If the root key was compromised, assess all organizations/projects reachable from it. If the audit signing key was compromised, flag checkpoints signed during the exposure window, rotate the signer, preserve old public keys and independently retained checkpoints, and issue a signed incident record.
7. Verify counts, decryptability, audit evidence, access policies and restoreability before closing the incident.

## Audit checkpoint key separation

Checkpoint signatures use a separately protected signing key with a different key ID, authorization policy and lifecycle from data encryption keys. Prefer a non-exportable signing key when the configured provider supports it. The signer signs a canonical checkpoint structure; the verification key and trust metadata are distributed to an independent verifier/archive. Export checkpoints out of band from the database at the configured cadence. Optional WORM storage retains checkpoints and audit exports. If external export is unavailable, alert on checkpoint backlog and document the maximum unanchored history; never report the DB chain as immutable.

See [ADR-0003](../decisions/0003-key-custody-and-bootstrap.md), [ADR-0005](../decisions/0005-tenant-isolation.md), [ADR-0006](../decisions/0006-audit-integrity.md), and [disaster recovery](disaster-recovery.md).
