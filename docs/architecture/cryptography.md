# Cryptographic architecture

**Status:** Phase 2 cryptographic foundation is implemented and developer-verified: AES-256-GCM envelope and key-wrap primitives, canonical AAD, a versioned local root-key provider, and wrapped organization/project key persistence. Phase 3 adds encrypted secret-version persistence. The developer reported Phase 6 automated checks passing on 2026-12-04; manual root/org rotation, static-secret schedule, dynamic-provider recovery and restore exercises remain open. DEK compromise/envelope migration is not implemented. This design is not a security certification.

## Goals and limits

Encrypt every secret value before it reaches PostgreSQL, Redis, logs, traces, backups, error messages, or API metadata. Use vetted cryptographic libraries and standard algorithms. Make algorithm and format identifiers explicit and support controlled migration. Design for quantum-resistant key establishment where protocols need it, without claiming the symmetric data-encryption layer or product is “quantum safe.”

## Envelope format

Each logical secret version gets a fresh random 32-byte DEK. Encrypt the serialized secret value using AES-256-GCM. Wrap the DEK under a project-level encryption key. That project key is wrapped/protected by its organization-level KEK, which is protected by the configured root key or external provider. Persist only:

- format and AAD schema versions;
- cipher identifier (`AES-256-GCM` initially), nonce, ciphertext and GCM tag (tag may be encoded with ciphertext);
- wrapped DEK, project-key ID/version and organization/root provider key IDs/versions needed to resolve the hierarchy;
- secret, environment, project and organization IDs plus secret version ID needed to reconstruct AAD;
- creation metadata, never secret content.

Use a fresh DEK per secret version and a CSPRNG for DEK and nonce. A DEK is not reused across logical versions. If the ciphertext itself must be re-encrypted, generate a fresh DEK and record a new immutable envelope revision for that same logical version; retain the prior envelope only as required by the backup/recovery policy. Enforce exact key/nonce/tag lengths, bounded ciphertext size, and supported algorithm/format allowlists when reading. AES-GCM nonce reuse with the same key is catastrophic; one encryption per DEK is the invariant for each envelope. Use Go's vetted `crypto/aes` and `crypto/cipher` implementations; never write primitives or nonce construction by hand without a reviewed standard/library contract.

Associated data is a deterministic, versioned, unambiguous binary encoding of: product/domain marker, organization ID, project ID, environment ID, secret ID, immutable version ID/number, and crypto-format version. Use length-prefixing or a canonical encoding, not string concatenation with separators. On decrypt, reconstruct from trusted persisted identifiers and reject any mismatch. AAD prevents ciphertext/wrapped DEK swapping across tenants, resources, and versions.

Wrapped child keys also need authenticated context. Bind each wrapping operation to the parent and child key IDs/versions, organization/project scope, key purpose, and wrapping-format version using the provider's authenticated context or a vetted AEAD wrapping construction. Reject a wrapped key if its stored scope or parent/version metadata does not match that context.

## Key hierarchy and providers

```text
Root key (protected local keyring or AWS KMS, Google Cloud KMS, or Azure Key Vault)
  └── organization KEK (one scope per organization)
       └── project encryption key (one scope per project)
            └── unique DEK per secret version/envelope revision
                 └── AES-256-GCM ciphertext
```

The implemented `keyprovider.Provider` interface exposes key references and narrowly scoped active-version, wrap and unwrap operations; it does not expose a generic raw-root-key getter. Audit signing uses a separate interface and key policy. External root adapters use provider-native authenticated context where available; Azure validates a context digest inside its RSA-OAEP-256 wrapped payload. Provider account, outage, rotation and recovery exercises remain open. Support envelope metadata for future provider/algorithm version migration.

The interface supports Rivergate-managed local key custody and native AWS KMS, Google Cloud KMS and Azure Key Vault root adapters. External root configuration is operator-managed and documented in [external root KMS operations](../operations/external-root-kms.md). Provider-backed logical organization/project keys may map to provider key/version references without exporting raw material, if the adapter preserves independent rotation and recovery at each logical scope.

The local provider uses an explicit operator-controlled bootstrap to provision versioned root-key files outside PostgreSQL and Redis, with owner-only mode checks, atomic create-without-overwrite and no server-startup regeneration. Local development `make -C ../rivergate-deployment up` may invoke the explicit root-keygen command for its ignored `../rivergate-deployment/.dev` keyring. Production operators must provision and independently back up keys before creating protected data. Multi-replica API/worker instances receive key versions via a protected directory mount. File permissions do not protect against host root; use host access controls and disk encryption. Never put root material in an image, plain Helm values, logs or environment dumps. Full procedure is in [key lifecycle and custody](key-lifecycle.md) and [ADR-0003](../decisions/0003-key-custody-and-bootstrap.md).

## Key lifecycle

- **Create:** bootstrap a root-key version; create organization KEKs and project encryption keys; record scope, version, provider and lifecycle metadata. Root and plaintext child-key material is never stored in PostgreSQL or Redis.
- **Root rotation:** create a new root version, rewrap each organization KEK under it, verify, checkpoint progress, then retire the old root only after required backups and replicas can use the new version.
- **Organization KEK rotation:** create a new organization KEK version, rewrap each project key in that organization, verify all projects and retained recovery points, then retire the old version by policy.
- **Project-key rotation:** create a new project key version, rewrap every stored DEK for that project, verify decryptability and counts, and retain the old project key until backup and restore requirements no longer need it. Phase 6 implements the rewrap job; retirement remains a separately controlled future operation.
- **DEK/data migration:** re-encrypt an affected secret version into a new immutable envelope revision with a fresh DEK only when compromise or format migration requires it; preserve logical secret version history and audit the migration.
- **Revoke/retire:** block new wraps under retired keys, preserve required unwrap operations for retained ciphertext, and invoke the explicit compromise procedure when compromised. Destroying an old key can make live records and backups unrecoverable.
- **Recovery:** restore exact key versions and provider access before restoring/serving ciphertext; validate organization and project hierarchy before exposing traffic.

Project-key rotation is implemented as a PostgreSQL-backed job that stores IDs/cursors only and checkpoints progress transactionally with its audit event. It does not use Redis leases. The worker rewraps each version DEK under a newly active project key while keeping prior keys retained. New root/organization rotation jobs store durable progress and retain old versions; root rotation requires a stopped API/worker maintenance window and a root-state match at startup/read/write boundaries. Runtime recovery and restore behavior remain to be verified. DEK/envelope migration remains future work. Rewrap verification must unwrap each child key with the new parent version and validate its metadata; never log key bytes or comparison material. Detailed ordered steps and failure handling are in [key lifecycle and custody](key-lifecycle.md).

The dynamic credential provider's encrypted DSN config follows the organization/project key hierarchy: a random config DEK encrypts the DSN, that DEK is wrapped under the selected organization's KEK version, and PostgreSQL stores the KEK reference, wrapped DEK and ciphertext. Dynamic generated account passwords are not persisted by Rivergate.

## Post-quantum scope

NIST finalized ML-KEM in FIPS 203 and ML-DSA/SLH-DSA in FIPS 204/205. ML-KEM establishes a shared key; it does not directly encrypt arbitrary secret values. AES-256-GCM remains the data-encryption mechanism. ML-DSA and SLH-DSA are signatures, not encryption. NIST's FIPS 203 page notes a planned correction/errata item, so adoption requires checking current official errata before implementation.

Go 1.24 release notes document `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024) and hybrid TLS X25519MLKEM768 support. That does not make ML-KEM a replacement for KMS envelope encryption, nor establish availability of Go standard-library ML-DSA/SLH-DSA APIs. For Rivergate, defer custom stored-key PQC until a concrete use case and maintained implementation review. Prefer protocol-level hybrid key establishment only where interoperable and supported by the Go TLS stack and peer. Keep crypto metadata/provider interfaces agile; do not claim FIPS validation unless the exact module/build/runtime validation supports the claim.

References: [Go 1.24 release notes](https://go.dev/doc/go1.24), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## Operational controls

Separate provider credentials from application config where possible and grant only wrap/unwrap for named keys. Restrict process access, ptrace/debug, heap dumps and crash reports. Minimize plaintext lifetime, do not reuse byte buffers across requests, never put plaintext in pooled/global caches, and clear local buffers on a best-effort basis. Go garbage collection means reliable memory zeroization cannot be promised; document the limitation. Use TLS between processes and providers. Ensure crypto errors are generic to clients and integrity failures are security events.

## Crypto testing requirements before implementation completion

Use known-answer vectors where applicable, tamper/AAD tests, malformed envelope tests, nonce/DEK uniqueness tests, provider contract tests, concurrency tests, key rotation/rewrap and restore tests. Review library implementation maturity and release status at adoption time. No custom algorithm, ad-hoc KDF, homemade KMS protocol, or unauthenticated encryption mode is permitted.
