# ADR-0003: Key custody and bootstrap

- **Status:** Accepted
- **Date:** 2026-12-04
- **Decision owner:** Product owner

## Context

Rivergate must support self-hosted operation without storing root key material alongside ciphertext in PostgreSQL or Redis. Key custody, backup and recovery determine whether a database backup can be decrypted and how much data a compromise exposes.

## Decision

Implement a provider abstraction with Rivergate-managed local key custody as the initial provider. Design the interface for future external KMS and HSM adapters; do not claim an adapter is supported until it is implemented and its permissions, rotation, failure and recovery behavior are validated.

Root key material is provisioned outside PostgreSQL, Redis, the application image, plain Helm values and environment-variable dumps. Local bootstrap is explicit and operator-controlled: generate keys from the OS CSPRNG, atomically provision a versioned key file in a protected location with restrictive permissions, validate ownership and mode at startup, and fail closed if the configured key is missing, malformed or inconsistent. Never silently regenerate a missing key. Multi-replica deployments receive the same applicable key versions through the deployment's protected secret/file mechanism. Protect the host/volume with access control and disk encryption; file permissions alone do not protect against host root.

The local root key protects organization KEKs. Organization KEKs protect project encryption keys. Project keys wrap per-version DEKs. Raw root key material is not persisted in PostgreSQL or Redis. PostgreSQL may store wrapped organization/project key material and non-secret key metadata; no plaintext key material is stored there.

## Bootstrap and custody procedure

1. An explicit initialization command creates the initial root key and key metadata, or imports a root key from an approved operator-controlled source. It does not create a production key as a side effect of server startup.
2. Write the root key version to an operator-selected protected file using atomic create/rename, restrictive permissions, and a clear failure if the target already exists. Never print or log key bytes.
3. Provision the key file to each authorized API/worker instance through a secret mount or equivalent protected mechanism. Do not expose it to dashboard, migration, or operator containers unless their role needs it.
4. Record only a key identifier/version and a fingerprint suitable for consistency checks, not the key itself. A fingerprint is not a substitute for custody controls.
5. Create and verify a protected recovery copy through the key backup procedure before storing production secrets. Keep recovery copies separate from database backups and require controlled access.

The Phase 2 local file format and explicit `root-keygen` command are implemented. Recovery-copy ceremony, production multi-replica distribution and any passphrase/quorum remain deployment and security-review details. This ADR authorizes local custody initially; it does not claim that a local file is equivalent to HSM-backed custody.

## Rotation and recovery

Key versions are immutable identifiers. New key versions are activated without deleting prior versions. Rotation proceeds down the hierarchy using resumable rewrap jobs and verification. Retain old versions until all dependent wrapped keys and retained backups no longer require them. Restore requires the root key versions that can unwrap the organization/project key records present at the restored database point.

If root key material is lost without a valid recovery copy, affected secrets may be unrecoverable. If compromised, stop new wraps under the affected version, preserve evidence, establish a trusted new root/provider key, rewrap all reachable child keys, assess database and backup exposure, and rotate user/workload credentials whose plaintext may have been accessible. Root compromise is treated as broad compromise; rewrapping alone cannot undo an attacker having copied plaintext or keys.

See [key lifecycle procedures](../architecture/key-lifecycle.md) for the operational sequence and failure handling.

## Consequences

The initial local provider maximizes self-hosting but places root-key storage, backup and host security responsibilities on the operator. External KMS/HSM providers can reduce local root custody but add provider availability, permission and recovery dependencies. No mode may put root key material in PostgreSQL or Redis. Database restore and key recovery must be practiced together.
