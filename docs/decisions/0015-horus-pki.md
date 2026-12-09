# ADR-0015: HORUS — PKI & Certificate Management

- **Status:** Accepted first-version contract; implementation present, operational review pending
- **Date:** 2026-12-06

## Context

HORUS owns CA policy, certificate lifecycle and public certificate inventory. ANUBIS owns protected cryptographic operations. A CA private key must not be returned to HORUS as an ordinary secret value.

## Accepted contract

1. HORUS calls ANUBIS through purpose-limited signing operations such as `SignCertificate(ca_key_reference, csr, signing_policy)`. ANUBIS authorizes the operation, loads the encrypted software key internally and returns only a signed public object. PostgreSQL stores certificate DER and opaque key references, never CA private keys.
2. The first CA key provider generates P-256 keys inside ANUBIS. ANUBIS encrypts each PKCS#8 key with a random AES-GCM DEK and wraps that DEK with the active project key. Project-key rotation rewraps these DEKs without re-encrypting the private key. Keys can be disabled or destroyed. Root and intermediate private keys remain online in the API process's software-backed custody boundary; this is not an offline-root or HSM deployment.
3. HORUS applies CA-specific DNS suffix, IP CIDR, email domain, EKU and maximum-validity policy. CSR signatures and SANs are validated before ANUBIS signs. Issuer policy is inherited by subordinate CAs and cannot be widened.
4. Issued certificates, CA hierarchy, lifecycle state, provenance, serial, SAN summary, owner and expiry are persisted as public metadata. Renewal creates a replacement and marks the prior record superseded. Explicit revocation updates inventory, invalidates the cached CRL, and is reflected in CRL/OCSP responses for Rivergate-managed CAs.
5. ACME account keys are generated and used inside ANUBIS. The first adapter allows only Let's Encrypt production and staging directory URLs and Cloudflare DNS-01. DNS tokens are referenced from ANUBIS secrets and read only for the authorized issuance operation. Issued chains are validated and stored. ACME revocation uses the account key.
6. The Kubernetes Operator generates the leaf key and CSR in the cluster, then stores the key and certificate chain only in a namespaced Kubernetes TLS Secret. HORUS API responses and CRD status contain no leaf private key. Workload identities may issue certificates under their scoped project policy.
7. External CA public certificates can be imported into HORUS inventory. External CA signing APIs, arbitrary ACME directories, DNS providers beyond Cloudflare, hardware-backed CA keys and dashboard certificate workflows are not part of this first implementation.

## Consequences and rollout requirements

- Deploy the forward-only HORUS migration before running the new API or Operator. Use the normal Rivergate migration job; API startup does not alter the schema.
- Treat the local root-key provider and database backups as part of CA key recovery. Protect the root key file and project key hierarchy according to the ANUBIS operations guides. Loss of the wrapping hierarchy makes software-backed CA keys unusable.
- Keep production CA issuance behind project policy and certificate-specific roles. Review `certificate_manager`, `certificate_issuer` and `certificate_reader` bindings before enabling machine issuance.
- Configure Cloudflare API tokens as ANUBIS `api_key` secrets with least-privilege DNS edit access for the intended zone. HORUS currently contacts Cloudflare and the configured Let's Encrypt directory directly from the API service; egress policy must permit those endpoints and DNS propagation checks.
- Root CA operations are online in v1. Operators needing an offline root must create and operate a separately controlled CA and import its public certificate; HORUS cannot use an external private CA signing API yet.
- Live CA hierarchy, revocation, ACME staging/production, Cloudflare, Kubernetes renewal, backup/restore and incident-recovery exercises remain necessary before production sign-off. Automated tests were not run for this implementation change.

## References

- [RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280/)
- [RFC 6960: Online Certificate Status Protocol](https://www.rfc-editor.org/rfc/rfc6960/)
- [RFC 8555: Automatic Certificate Management Environment](https://www.rfc-editor.org/rfc/rfc8555/)
