# ADR-0017: Customer-managed project KMS keys

**Status:** Accepted for the initial internal-provider implementation. Native AWS KMS, Google Cloud KMS and Azure Key Vault adapters are implemented for the deployment root wrapping key; the project KMS API still uses Rivergate's internal hierarchy. Adapter account and lifecycle exercises and independent security review are pending.

## Context

ANUBIS needs project-scoped cryptographic keys that applications can use through an audited API, Go SDK and CLI. These keys must remain separate from secret-value APIs while using Rivergate's existing tenant boundary, key custody and audit rules.

## Decision

- Create logical KMS keys within one organization and project. Generate 256-bit AES keys inside Rivergate and store only versions wrapped by the project's active encryption key. PostgreSQL stores identifiers, lifecycle metadata, wrapping-key references and ciphertext; it never stores plaintext managed-key material.
- Encrypt data with AES-256-GCM. Envelopes include a versioned format, algorithm, logical key ID/version, nonce, ciphertext and optional caller context. Bind the organization, project, key, version and context as authenticated data.
- Generate data keys as fresh 256-bit random DEKs. Return plaintext once alongside a copy wrapped by the selected logical KMS key. Rivergate does not persist generated plaintext DEKs.
- Rotation creates and activates a new managed-key version while retaining older versions for decryption. Project-key rotation rewraps managed key versions in bounded, durable batches. It does not change application ciphertext.
- A disabled key cannot encrypt or decrypt. Destruction requires prior disablement, clears every wrapped version and leaves tombstone metadata. Destruction is irreversible and is not scheduled for a grace period in this initial API.
- `key.manage` controls creation, rotation, status and destruction. `key.use` controls encryption, decryption, and data-key generation or unwrap. Both are evaluated at project scope by Rivergate policy bindings. Machine identities remain limited to their approved secret-delivery operations.
- Commit successful cryptographic-operation audit events before returning plaintext. Audit records contain operation, principal, tenant, key identifier and outcome only; never plaintext, ciphertext, nonces, key material or caller context.
- Use the existing internal root → organization KEK → project encryption key hierarchy for customer-managed project keys. External provider adapters may wrap the hierarchy's root child keys, using operator-managed references and provider-native workload authentication. They do not change the customer-facing project KMS key format or export logical project key material.

## Consequences

Applications can use project KMS keys without sending them through the secret engine. Key-use permission is distinct from secret-value permission. Disabling a key temporarily prevents access to ciphertext encrypted by every retained version. Destroying a key makes all data encrypted under its versions unrecoverable. Operators must retain backups and the root-key versions required for recovery. Cloud account and restore exercises are still required before production use; see the [external root KMS operations guide](../operations/external-root-kms.md).
