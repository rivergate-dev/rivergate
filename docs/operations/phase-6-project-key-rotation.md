# Phase 6 first increment: project-key rotation

**Status:** Implemented; the developer reported automated checks passing on 2026-12-04. Complete the disposable recovery exercise and independent security review before relying on it operationally.

## Checks to run manually

```sh
make test
make test-integration
make lint
make build
make -C ../rivergate-deployment config
```

`make test-integration` applies migration `000010_project_key_rotation.sql` and runs an integration test that rewraps a historical DEK and verifies the secret still decrypts. The test suite has not been run by the implementation agent.

## Dashboard smoke

1. Start the local stack with `make -C ../rivergate-deployment up` and sign in as an organization owner with key-management permission.
2. Create disposable secrets with multiple immutable versions in a project. Do not use real credentials.
3. Open **Keys and audit**, select the project, and start **Rotate project key**. Confirm that a verified database backup and root-key recovery copy are available.
4. Confirm the new project key appears as active and the previous version is retained. The progress view must contain only IDs, key versions and counters.
5. Wait for the job to report `completed`. Restart the worker during a sufficiently long disposable rotation and confirm the job resumes from its durable progress.
6. Reveal the current and historical test values after completion; verify each value matches what was written. Create and reveal a new version and confirm it uses the new active key.
7. Confirm the audit trail has start, batch-progress and completion records, with no key bytes, DEKs, wrapped material or secret values.
8. Repeat the start request while a job is running and confirm it returns the same job rather than creating another active key/job.

Previous key versions remain retained. Do not revoke or delete them as part of this smoke. This increment does not rotate organization KEKs, root keys, the credentials represented by secrets, or dynamically provisioned credentials. Customer-facing KMS APIs are approved ANUBIS scope, but are not part of this rotation increment and need their own API/security design.
