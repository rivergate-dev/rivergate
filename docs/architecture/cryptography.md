# Cryptographic architecture

**Status:** Phase 0 proposal. This design is a system architecture, not a security certification. No implementation or cryptographic test has been run in this empty workspace.

## Goals and limits

Encrypt every secret value before it reaches PostgreSQL, Redis, logs, traces, backups, error messages, or API metadata. Use vetted cryptographic libraries and standard algorithms. Make algorithm and format identifiers explicit and support controlled migration. Design for quantum-resistant key establishment where protocols need it, without claiming the symmetric data-encryption layer or product is “quantum safe.”

## Envelope format

Each secret version gets a fresh random 32-byte DEK. Encrypt the serialized secret value using AES-256-GCM. Wrap the DEK under a project-scoped KEK via a configured provider. Persist only:

- format and AAD schema versions;
- cipher identifier (`AES-256-GCM` initially), nonce, ciphertext and GCM tag (tag may be encoded with ciphertext);
- wrapped DEK, wrapping/provider key ID and immutable key version;
- secret, environment, project and organization IDs plus secret version ID needed to reconstruct AAD;
- creation metadata, never secret content.

Use a fresh DEK per secret version and a CSPRNG for DEK and nonce. Enforce exact key/nonce/tag lengths, bounded ciphertext size, and supported algorithm/format allowlists when reading. AES-GCM nonce reuse with the same key is catastrophic; one fresh DEK per version greatly reduces the risk, and implementation must still enforce a single encryption operation for each DEK. Use Go's vetted `crypto/aes` and `crypto/cipher` implementations; never write primitives or nonce construction by hand without a reviewed standard/library contract.

Associated data is a deterministic, versioned, unambiguous binary encoding of: product/domain marker, organization ID, project ID, environment ID, secret ID, immutable version ID/number, and crypto-format version. Use length-prefixing or a canonical encoding, not string concatenation with separators. On decrypt, reconstruct from trusted persisted identifiers and reject any mismatch. AAD prevents ciphertext/wrapped DEK swapping across tenants, resources, and versions.

## Key hierarchy and providers

```text
Customer / Rivergate KEK (external KMS/HSM or approved software provider)
  └── project KEK (provider key or key version metadata)
       └── wrapped per-version DEK
            └── AES-256-GCM ciphertext
```

The `KeyProvider` interface should expose narrowly scoped operations such as `Wrap(ctx, keyRef, plaintextDEK)` and `Unwrap(ctx, keyRef, wrappedDEK)`, plus capability metadata. A provider never receives secret plaintext. Do not make a generic `GetKey` API that exports non-exportable KMS material. Model provider error classes (permanent, retryable, revoked, throttled) without leaking values. Support envelope metadata for future provider/algorithm version migration.

The interface can accommodate Rivergate software-managed keys, customer-provided keys, AWS KMS, Google Cloud KMS, Azure Key Vault and HSMs, but each adapter must be validated against actual provider APIs, permissions, quotas, deletion and recovery behavior before claiming support. Cloud providers may wrap DEKs directly; project KEKs can be logical records mapped to provider key/version references rather than exported raw keys.

Software-managed mode must not silently generate a root key in the database, image, environment dump, or container filesystem. Candidate bootstrap paths are an operator-mounted key file or an explicit operator-controlled key ceremony. The choice, backup/recovery process, multi-replica distribution, rotation and compromise response require approval (ADR-0003). For production, external KMS/HSM is the recommended default where available.

## Key lifecycle

- **Create:** create/provider-register a new KEK version; record reference, scope, algorithm/capability and lifecycle state; never store its secret material in PostgreSQL.
- **Normal KEK rotation:** add a new key version, keep old versions decrypt-capable, rewrap DEKs in resumable batches, verify decryptability and counts, then mark old versions retired after policy and backup retention permit. Rewrapping leaves ciphertext unchanged.
- **DEK/data migration:** re-encrypt a secret version with a fresh DEK only when algorithm/data compromise or format migration requires it; preserve version history and audit every migration.
- **Revoke/retire:** block new wraps under retired keys, preserve required unwrap operations for retained ciphertext, and require an explicit emergency process for compromise. Destroying an old key can render backups and historical versions unrecoverable.
- **Recovery:** restore key references and key-provider access before ciphertext restore; document quorum/administrative recovery independent from application DB backups.

Rotation jobs store IDs/cursors only, use leases, checkpoint progress, and can be rerun safely. They must never make prior data inaccessible on ordinary rotation. Rewrap verify is decrypting with the new wrapped key and comparing expected version metadata; do not log DEKs or comparison material.

## Post-quantum scope

NIST finalized ML-KEM in FIPS 203 and ML-DSA/SLH-DSA in FIPS 204/205. ML-KEM establishes a shared key; it does not directly encrypt arbitrary secret values. AES-256-GCM remains the data-encryption mechanism. ML-DSA and SLH-DSA are signatures, not encryption. NIST's FIPS 203 page notes a planned correction/errata item, so adoption requires checking current official errata before implementation.

Go 1.24 release notes document `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024) and hybrid TLS X25519MLKEM768 support. That does not make ML-KEM a replacement for KMS envelope encryption, nor establish availability of Go standard-library ML-DSA/SLH-DSA APIs. For Rivergate, defer custom stored-key PQC until a concrete use case and maintained implementation review. Prefer protocol-level hybrid key establishment only where interoperable and supported by the Go TLS stack and peer. Keep crypto metadata/provider interfaces agile; do not claim FIPS validation unless the exact module/build/runtime validation supports the claim.

References: [Go 1.24 release notes](https://go.dev/doc/go1.24), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## Operational controls

Separate provider credentials from application config where possible and grant only wrap/unwrap for named keys. Restrict process access, ptrace/debug, heap dumps and crash reports. Minimize plaintext lifetime, do not reuse byte buffers across requests, never put plaintext in pooled/global caches, and clear local buffers on a best-effort basis. Go garbage collection means reliable memory zeroization cannot be promised; document the limitation. Use TLS between processes and providers. Ensure crypto errors are generic to clients and integrity failures are security events.

## Crypto testing requirements before implementation completion

Use known-answer vectors where applicable, tamper/AAD tests, malformed envelope tests, nonce/DEK uniqueness tests, provider contract tests, concurrency tests, key rotation/rewrap and restore tests. Review library implementation maturity and release status at adoption time. No custom algorithm, ad-hoc KDF, homemade KMS protocol, or unauthenticated encryption mode is permitted.
