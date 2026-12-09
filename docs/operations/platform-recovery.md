# Platform backup and disaster recovery operations

Rivergate platform operations store encrypted database recovery points in a private persistent directory. This is separate from OSIRIS organization observability. The API queues operator requests; the worker runs backups, verification, retention and isolated restore exercises. Backup files include a custom-format PostgreSQL dump and a sanitized, encrypted Rivergate configuration snapshot.

## Configure the backup boundary

1. Provision a persistent directory available at the same absolute path to every API and worker replica. Restrict it to the service account (`0700`). This first implementation uses local filesystem storage; replicate the encrypted files and manifest to a separate failure domain using your platform's protected storage replication.
2. Generate a dedicated 32-byte backup-encryption key outside PostgreSQL and the backup directory. Mount it as a regular file owned by the service account with mode `0600`. Do not reuse a Rivergate root key, database password, audit signing key, or ANUBIS secret.
3. Set the following on both API and worker:

   - `PLATFORM_BACKUP_DIR`: absolute persistent directory.
   - `PLATFORM_BACKUP_KEY_FILE`: absolute path to the 32-byte encryption key.
   - `PLATFORM_BACKUP_INTERVAL`: schedule such as `24h`.
   - `PLATFORM_BACKUP_RETENTION`: number of ready recovery points to retain.

   The application image includes `pg_dump` and `pg_restore`. Apply all migrations, including 22 and 23, before starting the API or worker.

4. Keep the backup-encryption key available for at least as long as any encrypted backup may be restored. Key rotation requires retaining the old key until all files encrypted with its fingerprint expire; this release accepts one configured backup key at a time.
5. Configure an isolated empty PostgreSQL database for restore exercises with a name beginning `rivergate_restore_`, for example `rivergate_restore_drill`. You can create it from `template0` (`createdb --template=template0 rivergate_restore_drill`); PostgreSQL's template0 still provides its default empty `public` schema, which the restore preflight accepts. Set it as `PLATFORM_RESTORE_DATABASE` on the worker and API. The service connects using the configured PostgreSQL host, TLS mode and service credentials. The restore role must own the recovery database and be allowed to create database objects.

Do not point the restore setting at a production database. A restore exercise checks that the target has no user schemas or objects before restoring. It runs `pg_restore` without clean or drop options, so a failed preflight or object collision cannot remove existing target data. The configured source database is never the restore target.

## Run and verify recovery points

- The worker queues a scheduled backup when the interval has elapsed. A system administrator can also select **Run backup** in the platform recovery workspace.
- Use **Verify** to authenticate the manifest, verify encrypted-file digests and AES-GCM tags, decrypt the archive into a mode-0600 temporary workspace, and ask `pg_restore` to inspect the PostgreSQL archive. Temporary plaintext is removed after the operation.
- Use **Restore test** to restore into the isolated target and validate schema version, a project-key unwrap, a secret-envelope authentication sample, every audit hash chain, and signed audit checkpoints.
- If the source PostgreSQL database is unavailable, provision a fresh empty database with the configured `rivergate_restore_*` name, mount the backup directory and key, load the deployment configuration and credential files, then run `rivergate-platform-restore <backup-id>`. The command validates the authenticated sidecar and encrypted archives without reading the source database catalog, and reports restored key references and audit signer IDs. To bring the recovered database online, set `DATABASE_NAME` to that database and unset `PLATFORM_RESTORE_DATABASE`; then validate root-key and audit-signing custody before serving traffic.
- A successful backup is not evidence that key custody is recoverable. Review every root key ID/version in the manifest and maintain its protected recovery copy separately. Audit signing private keys and their trusted public keys also remain outside these backups.
- The restore target is left populated after either a successful exercise or standalone restore. Recreate it as an empty isolated database before another restore.

The platform recovery workspace shows backup freshness, integrity-check time, key references, queued/running/failed jobs and restore-check results. It does not expose backup key bytes, database credentials, root keys, audit signing keys, or secret plaintext. Job failures and stale backups appear as dashboard alerts; configure Prometheus and Alertmanager separately for notification delivery.

## Recovery boundary

The PostgreSQL dump contains encrypted secret envelopes, wrapped key metadata, ANUBIS KMS records, HORUS CA and certificate state, identity and policy data, and audit records. The encrypted configuration snapshot contains non-secret connection and deployment settings plus credential-file paths. It does not contain credential-file contents, local root-key bytes, audit signing private-key bytes, Redis OIDC flow state, or Kubernetes target Secret values.

The catalog and encrypted files are stored in PostgreSQL and the configured directory respectively. Keep replicated copies of the encrypted data files, the authenticated `.manifest.json` sidecars, the backup-encryption key, root-key recovery material, audit signing-key trust material, and deployment-specific credential recovery information in separately protected failure domains. The dashboard records a local restore exercise; operators remain responsible for an independent copy and documented RPO/RTO targets.
