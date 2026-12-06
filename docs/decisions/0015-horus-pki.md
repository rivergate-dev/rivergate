# ADR-0015: HORUS PKI and certificate lifecycle

- **Status:** Product scope approved by owner on 2026-12-06; implementation/security contract proposed
- **Date:** 2026-12-06

## Context

HORUS is an approved Rivergate capability for PKI and certificate lifecycle management. It must cover certificate authorities, issuance, renewal, revocation, internal TLS, ACME/Let's Encrypt integration, and Kubernetes certificate automation. A CA signing key can issue credentials that are trusted by every relying party in its scope; treating it like an ordinary ANUBIS secret would not provide appropriate custody, policy or recovery controls.

## Product boundary

- HORUS manages customer private CA hierarchies, internal TLS certificates and certificates issued under those CAs.
- HORUS includes an ACME client integration for eligible public certificates from external ACME providers such as Let's Encrypt. Rivergate does not operate a public Web PKI CA.
- Kubernetes certificate delivery and renewal use an explicit controller/agent integration. Cluster API credentials and private key material are not stored in a Rivergate database or placed in CRD status.
- Certificate policy, CA lifecycle, private-key custody and issuance audit are separate from ANUBIS secret-value access and OSIRIS operational telemetry.

## Proposed security contract

1. Root CA creation and use require a separately protected signing key provider. The root should be offline or used only for tightly controlled hierarchy operations. Intermediate signing keys must not be stored as plaintext in PostgreSQL, Redis, logs, container images or backups. An encrypted software key can be considered for development only; production custody requirements remain an implementation gate.
2. Expose cryptographic operations through a narrow signing interface. Do not add a generic API that returns CA private-key bytes. Evaluate HSM/KMS-backed providers and define supported key algorithms, backup and restore before selecting a certificate profile.
3. Treat a CSR as a request, not an authorization. Apply an issuer-specific policy to subject/SANs, key usage, extended key usage, validity period, algorithms, enrollment identity and approval requirements. Default-deny names and usages not explicitly granted.
4. Record issuance, renewal, revocation, issuer changes, trust distribution and policy changes in a durable, append-only audit trail. Include certificate serial/issuer identifiers and outcomes, never private keys or secret challenge material.
5. Define revocation publication and relying-party behavior before enabling issuance. Choose and operate CRL, OCSP, short-lived certificates, or an explicit combination; define freshness, availability, retention and incident response. Use a standards-conformant X.509 profile such as the applicable [RFC 5280](https://www.rfc-editor.org/info/rfc5280/) profile.
6. For external ACME, restrict directory endpoints and challenge integrations, protect ACME account keys, validate callback/network destinations, and use the protocol's account/order/challenge/revocation lifecycle as specified in [RFC 8555](https://www.rfc-editor.org/info/rfc8555/). ACME automation must not permit arbitrary outbound requests or silently bypass domain-ownership validation.
7. Maintain a certificate inventory with issuer, serial, subject/SAN summary, owner, purpose, issue/expiry/revocation state and provenance. Avoid storing private keys or sensitive CSR extensions in inventory records.

## Open decisions before implementation

- Root/offline workflow and recovery model; approved signing backends and algorithms.
- Private CA hierarchy constraints, certificate profiles, serial generation and tenant isolation.
- Revocation publication model (CRL/OCSP/short-lived) and availability guarantees.
- Issuance approval policy, workload identity integration and certificate ownership model.
- ACME account ownership, allowed providers, challenge adapters, DNS credentials and outbound network policy.
- Kubernetes controller boundary, CSR approval behavior, key generation location and delivery/revocation lifecycle.
- HA, backup, restore, CA rollover and compromise/recovery runbooks.

## Consequences

HORUS is in Rivergate's approved product scope, but issuance is not ready to implement from product bullets alone. The trust/key custody, certificate profile, revocation, ACME egress and recovery choices must be reviewed before creating the API, schema, controller or dashboard. References: [RFC 5280](https://www.rfc-editor.org/info/rfc5280/) and [RFC 8555](https://www.rfc-editor.org/info/rfc8555/).
