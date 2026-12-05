# Key hierarchy rotation operator guide

## Root key rotation

This is a maintenance operation. Run it only against a disposable environment until the Phase 6 review is complete. The API and worker must be stopped before the database root pointer changes.

1. Confirm the database backup and independent recovery copies of the current root key directory. Identify an operator ID for audit attribution.
2. Stop the API and worker while leaving PostgreSQL and Redis running:

   ```sh
   docker compose -f ../rivergate-deployment/compose.yaml stop api worker
   ```

3. Create and activate a new immutable version, then back up and verify that version through the protected recovery process:

   ```sh
   go run ./cmd/root-keygen --key-dir ../rivergate-deployment/.dev/secrets/root-keys --version 2 --activate
   ```

4. Create the audited root rewrap job. For local Compose development:

   ```sh
   make root-key-rotate OPERATOR_ID=my-operator
   ```

   The CLI records the new root version in PostgreSQL and creates a durable job. It prints the job ID; record it for status checks.

5. Start API and worker with a keyring containing both old and new versions:

   ```sh
   docker compose -f ../rivergate-deployment/compose.yaml up -d api worker
   ```

   Startup validates the active root reference against PostgreSQL. The worker rewraps organization KEKs and the OIDC config data key in bounded audited batches.

6. Inspect progress:

   ```sh
   go run ./cmd/root-key-rotate --key-dir ../rivergate-deployment/.dev/secrets/root-keys --job "$JOB_ID"
   ```

7. Verify OIDC login, secret reads, organization-key metadata, and audit integrity. Keep both root versions in protected recovery storage for all supported backup and restore points. Rivergate does not delete old root versions.

If API or worker startup fails after the database state has advanced, restore the complete keyring including the new active version. Do not change the database pointer back manually: some children may already be wrapped under the new root. Preserve backups and use a reviewed recovery procedure.

## Organization KEK rotation

An organization principal with key-management permission starts rotation at:

```text
POST /api/v1/organizations/{organization}/key-rotations
GET  /api/v1/organizations/{organization}/key-rotations/{job}
```

The API creates a new active organization KEK; the worker rewraps project keys and dynamic-provider configuration DEKs that still reference the previous KEK. It leaves secret ciphertext and per-version DEKs unchanged. Wait for `status: completed`, then verify existing secret versions still decrypt and PostgreSQL provider configuration still loads. Do not revoke or remove the old key version based only on job completion; backups can still depend on it.

## Stored static secret rotation schedule

The secret rotation policy API accepts an interval from `3600` to `31536000` seconds. When due, the worker persists one pending request and a durable audit event. A user or provider must rotate the external credential and publish the replacement through the ordinary secret update API. That update completes the pending request. Rollback does not complete it. Rivergate does not modify an external service through this schedule.

For a disposable smoke exercise, set a test secret's interval, move its `next_rotation_at` into the past in the local database, and wait for one worker pass (up to one minute). Fetch its rotation requests and confirm exactly one pending item. Publish a new version using the normal update endpoint and confirm the request is completed with that version number. Verify due and completion events in the audit log. Do not run the direct timestamp update against production data.
