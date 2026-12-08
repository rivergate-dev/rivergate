# ADR-0010: Resumable project-key rotation

- **Status:** Accepted for the Phase 6 first increment; automated checks developer-reported passing on 2026-12-04; manual recovery review pending
- **Date:** 2026-12-04

## Context

Project keys wrap per-version secret DEKs and customer-managed KMS key versions. Rotation must survive worker restarts, preserve immutable ciphertext and version history, and never expose key bytes or secret values to job storage.

## Decision

The project-key rotation workflow rotates project encryption keys and rewraps secret DEKs in `secret_versions` and customer-managed KMS key material in `anubis_kms_key_versions`:

1. An authorized request locks the project key scope, creates a new project key under the active organization KEK, retains the old key, and activates the new key in one PostgreSQL transaction. It inserts a durable job and the audit event in that same transaction. Repeated requests return the current running job and are audited.
2. The worker polls PostgreSQL for pending project-key jobs. Each batch is limited to 100 wrapped records and uses a row-locked job record with `SKIP LOCKED`, a durable typed cursor for secret versions or KMS key versions, and a PostgreSQL transaction. Job records contain identifiers and counters only; no key bytes, DEKs, secret values, or ciphertext are copied into job state or Redis.
3. Each batch unwraps and rewraps the same child key under the new project key. It updates only the parent project-key reference and wrapped child bytes; secret ciphertext, nonce, AAD, logical version ID, and version number do not change. Progress and its audit event commit with the batch. A failed batch rolls back and resumes from the prior cursor.
4. Secret-version and KMS key-version writes take a shared lock on the active project-key record through their transaction. Rotation's active-key change therefore fences a write that previously resolved the old key: it either commits before activation or fails and can be retried using the new active key.
5. Completion means every retained secret DEK and KMS key version points to the new key. Previous project-key records remain retained; this workflow does not destroy or revoke old key versions because backups and restore points may still depend on them.

This is a database-bound job, so PostgreSQL is both the durable queue and source of truth for this increment. Redis Streams and external side-effect delivery remain outside this job. Future jobs with provider or destination-system effects must follow a separately accepted outbox/reconciliation design.

## Consequences and limits

- New secret versions use the new active project key as soon as the start transaction commits, while old history remains decryptable during rewrap.
- A batch is atomic with its audit record. Worker restart resumes from the last committed cursor. The worker does not retire old key versions.
- This workflow rotates project keys only. Organization KEK rotation, root-key rotation, DEK compromise response/re-encryption, automated secret credential rotation, dynamic credentials, leases, schedules, and external provider adapters are covered separately.
- Customer-managed project KMS behavior is defined in [ADR-0017](0017-customer-managed-kms.md). Native external KMS adapters currently back the deployment root provider; direct external wrapping of project KMS keys remains out of scope.
- Production use still requires integration verification, failure/recovery exercises, independent security review, and an explicit retention policy for retained keys and backups.
