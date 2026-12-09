# Cryptographic architecture

**Status:** ANUBIS supports legacy format-v1 envelopes and format-v2 AES-256-GCM envelopes in classical, ML-KEM-768 post-quantum, and hybrid modes. New secret versions default to hybrid mode. New writes use crypto suite 2: the organization KEK protects each ML-KEM private seed, and hybrid mode applies separate project-key and KEM-derived authenticated wraps to the DEK. Suite 1 remains readable for migration compatibility. The design has not received an independent cryptographic review or security certification.

## Goals and limits

Encrypt every secret value before it reaches PostgreSQL, Redis, logs, traces, backups, error messages, or API metadata. Use vetted cryptographic libraries and standard algorithms. Make algorithm and format identifiers explicit and support controlled migration. Design for quantum-resistant key establishment where protocols need it, without claiming the symmetric data-encryption layer or product is “quantum safe.”

## Envelope format

Each logical secret version gets a fresh random 32-byte DEK. Encrypt the serialized secret value using AES-256-GCM. In format v1, wrap the DEK under a project-level encryption key. In format v2, the configured crypto mode determines how the DEK wrapping key is derived. The project key is protected by its organization-level KEK, which is protected by the configured root key or external provider. Persist only:

- format and AAD schema versions, crypto mode/suite, and key-wrap/KDF/KEM identifiers and versions;
- cipher identifier (`AES-256-GCM` initially), nonce, ciphertext and GCM tag (tag may be encoded with ciphertext);
- wrapped DEK, optional ML-KEM encapsulation ciphertext and protected ML-KEM private seed, seed-protector type/reference, project-key ID/version and organization/root provider key IDs/versions needed to resolve the hierarchy;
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

Format-v2 supports three operator-selected modes through `ANUBIS_CRYPTO_MODE` (or Helm's `anubisCryptoMode`):

- `classical`: AES-256-GCM encrypts the value and the project key wraps the DEK, matching the established symmetric hierarchy in a fully versioned format.
- `post-quantum`: a fresh ML-KEM-768 keypair is created per envelope. The encapsulated shared secret feeds HKDF-SHA-256 to derive the DEK wrapping key. In suite 2, the organization KEK wraps the private seed; PostgreSQL stores only that wrapped seed and the public encapsulation ciphertext.
- `hybrid` (default): suite 2 first wraps the DEK with the project key, then wraps that authenticated ciphertext with a key derived from the ML-KEM shared secret. Both independent authenticated unwraps must succeed to recover the DEK. This replaces suite 1's custom concatenation combiner. The suite 2 construction and key lifecycle still require independent cryptographic review before production security claims.

In suite 2 post-quantum and hybrid modes, the ML-KEM private seed is protected by the organization KEK, which is a separate logical custody boundary from the project key. Project-key rotation leaves that seed wrap intact; organization-key rotation rewraps it and updates its reference. This does not protect against compromise of the organization's KEK or the Rivergate root provider.

The data cipher remains AES-256-GCM in all modes. AES-256 is commonly described as retaining roughly 128-bit security against an idealized Grover search; no mode makes the whole product “quantum safe.” ML-KEM is standardized in NIST FIPS 203 and establishes a shared secret rather than encrypting arbitrary data. The implementation uses Go's standard-library `crypto/mlkem`; this is not a FIPS 140 validation of Rivergate's build or runtime. Check current NIST errata and implementation guidance as part of release review.

HORUS can create root and intermediate CAs using ML-DSA-44, ML-DSA-65 or ML-DSA-87 as well as ECDSA P-256. Go 1.27's `crypto/x509` supports ML-DSA certificate signatures and public keys; ECDSA remains the default for broad client compatibility. OCSP response signing currently supports RSA and ECDSA keys, so ML-DSA CAs cannot sign OCSP responses through that path. RFC 9909 now defines SLH-DSA public-key and signature encodings for X.509 certificates and CRLs, but the Go X.509 implementation used here does not parse or issue SLH-DSA certificates. HORUS therefore still needs a dedicated RFC 9909 codec and chain-validation path, plus an ecosystem compatibility decision, before it can issue and manage SLH-DSA chains; see [the HORUS SLH-DSA compatibility boundary](horus-slh-dsa-compatibility.md). ML-DSA support is not a FIPS 140 validation claim.

Format-v1 and crypto-suite-1 records remain decryptable. New writes use format v2, crypto suite 2, and the configured mode; changing the operator setting affects new writes only. Project-key rotation rewraps suite 1 seeds and updates the DEK's project-key wrap while preserving suite 2 organization-protected seeds; organization-key rotation rewraps suite 2 seeds. For suite 2 hybrid envelopes, project-key rotation updates the inner project-key wrap while preserving the outer KEM-derived wrap. This is key rewrapping, not ciphertext re-encryption. For older versions, rollback decrypts the stored envelope and creates a new version using the current configured mode.

References: [Go `crypto/mlkem` API](https://pkg.go.dev/crypto/mlkem), [Go `crypto/mldsa` API](https://pkg.go.dev/crypto/mldsa), [Go `crypto/x509` API](https://pkg.go.dev/crypto/x509), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [RFC 9909: SLH-DSA for X.509 PKI](https://www.rfc-editor.org/rfc/rfc9909.html).

## Operational controls

Separate provider credentials from application config where possible and grant only wrap/unwrap for named keys. Restrict process access, ptrace/debug, heap dumps and crash reports. Minimize plaintext lifetime, do not reuse byte buffers across requests, never put plaintext in pooled/global caches, and clear local buffers on a best-effort basis. Go garbage collection means reliable memory zeroization cannot be promised; document the limitation. Use TLS between processes and providers. Ensure crypto errors are generic to clients and integrity failures are security events.

## Crypto testing requirements before implementation completion

Use known-answer vectors where applicable, tamper/AAD tests, malformed envelope tests, nonce/DEK uniqueness tests, provider contract tests, concurrency tests, key rotation/rewrap and restore tests. Review library implementation maturity and release status at adoption time. The hybrid combiner and overall key lifecycle need independent cryptographic review before claiming production post-quantum assurance. No custom cipher, unauthenticated encryption mode, or FIPS validation claim is permitted.
