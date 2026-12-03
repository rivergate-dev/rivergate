# ADR-0003: Key custody and bootstrap

- **Status:** Approval required
- **Date:** 2026-12-04

## Context

The application can encrypt with a sound envelope design and still fail confidentiality if the KEK is stored beside ciphertext, baked into the image, supplied as an environment string, or lost without recovery. Self-hosted and disconnected deployments may not have cloud KMS. The selected key bootstrap, replica distribution and recovery ceremony materially affect security and operability.

## Proposed direction

Support an external KMS/HSM provider as the recommended production mode. Permit a Rivergate-managed software provider only when a root key is provisioned outside PostgreSQL/Redis/image and the deployment explicitly accepts key-file custody. The server process receives least-privilege wrap/unwrap access. Recovery material and operational config are backed up separately from database backups. Never generate a persistent implicit key on first startup.

## Options requiring product approval

1. **External KMS required for production; local provider for development only.** Stronger key separation, but excludes air-gapped and smaller self-hosted production users.
2. **External KMS recommended; software-managed provider supported for production** using an operator-provisioned key file/mount and documented recovery/rotation ceremony. Broader self-hosting, but customer bears root-key distribution, storage and backup risk.
3. **Another bootstrap model**, such as Shamir quorum ceremony or HSM-only deployment, with explicit ownership and recovery UX.

Default recommendation is option 2 to satisfy self-hosting while making custody limits explicit. Approval must also define whether tenant-controlled KEKs are a launch requirement or later feature. No plaintext KEK enters DB/Redis/Helm values/env dumps; no code should proceed with a guessed bootstrap.

## Consequences

Provider API, software key file format, rotation, HA distribution, backup/restore and admin UX depend on this decision. All encryption implementation remains gated until approved and independently reviewed.
