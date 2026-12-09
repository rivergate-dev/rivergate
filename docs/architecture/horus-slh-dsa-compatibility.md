# HORUS SLH-DSA compatibility boundary

**Status:** Design recorded; SLH-DSA issuance is not enabled.

RFC 9909 defines SLH-DSA algorithm identifiers and encodings for X.509 certificates and CRLs. The Go 1.27 `crypto/x509` implementation used by Rivergate does not parse SLH-DSA public keys or signatures and cannot issue certificates with an SLH-DSA `crypto.Signer`. RFC support exists on the wire, but the current HORUS parser, issuer, and verifier cannot manage that wire format end to end.

## Required HORUS capability

SLH-DSA must be a CA signing algorithm, not an isolated message-signing endpoint. HORUS must be able to create and reload root and intermediate CAs, issue and renew leaf certificates, validate CSRs and certificate chains, build issuer chains, produce CRLs, and expose the public certificate material. A failure in any of those paths would leave an authority that can sign but cannot be safely operated.

## Compatibility design

1. Keep the algorithm identifier and parameter set on each ANUBIS signing-key record. Bind the stored identifier to the private key and public key on every signing operation, as HORUS already does for ECDSA and ML-DSA.
2. Add a narrow RFC 9909 codec for `SubjectPublicKeyInfo`, `AlgorithmIdentifier`, certificate and CRL signatures, and supported PKCS #10 requests. Require absent algorithm parameters, zero unused bits in public-key/signature bit strings, canonical DER, and the RFC 9909 empty context for PKIX operations.
3. Add an SLH-aware certificate representation and path verifier. Do not route an SLH certificate through `x509.ParseCertificate`, `Certificate.CheckSignature`, `Certificate.Verify`, `x509.CreateCertificate`, or `x509.CreateRevocationList` in this Go version; those standard-library entry points do not support SLH-DSA.
4. Preserve HORUS policy checks while parsing all signed fields from the exact DER that will be verified: issuer and subject names, validity, constraints, key usage, SANs, serial, SKI, AKI, and extensions. Reject duplicate, unsupported critical, malformed, or non-canonical fields.
5. Make the selected pure or pre-hash SLH-DSA variant explicit in the CA algorithm metadata and OID. RFC 9909 forbids substituting pure and pre-hash variants even where the mathematical key material is compatible.
6. Add a separately reviewed OCSP response path or clearly prohibit OCSP for SLH-DSA authorities. CRL signing is covered by RFC 9909 but still needs HORUS's own DER and verification integration.
7. Keep SLH-DSA CA creation disabled until the supported external clients, OpenSSL/provider versions, CSR sources, CRL consumers, and trust-store behavior have been exercised against RFC 9909 vectors and independent interoperability vectors.

## Implementation gate

This is a high-risk parser and signature-verification change. Implement it only with a maintained FIPS 205 implementation, RFC 9909 known-answer and malformed-DER coverage, end-to-end CA/CSR/issuance/renewal/revocation tests, and independent cryptographic review. Do not enable SLH-DSA by adding a UI option or by hand-building a certificate while HORUS still relies on Go's unsupported X.509 parser for subsequent operations.

References: [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html), [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Go `crypto/x509`](https://pkg.go.dev/crypto/x509).
