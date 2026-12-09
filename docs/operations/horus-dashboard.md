# HORUS dashboard

HORUS — PKI & Certificate Management is available in the authenticated Rivergate dashboard. API authorization remains authoritative: the UI only shows operations allowed to the current principal and selected organization/project.

## Choose a project

Select an organization, then choose one of its projects. Certificate authorities, certificates, ACME accounts and DNS provider references are project-scoped. If the organization has no project yet, create one before configuring HORUS.

## Manage certificate authorities

The Authorities view lists CA name, type, parent, validity and status. From it you can:

- Create a software-backed P-256 root authority with a bounded subject policy.
- Create an intermediate under an active parent; HORUS checks that validity, path length and name/EKU policy do not exceed the parent.
- Import an external CA's public certificate into inventory. Import does not transfer a private key or configure external signing.
- Disable an authority to stop issuance or destroy its protected ANUBIS key when no live certificates or child authorities depend on it.

The UI never requests or displays CA private-key bytes. ANUBIS authorizes and performs signing operations against the protected key reference.

## Issue, renew and revoke

For a private CA, submit a PEM CSR and purpose. The caller generates and retains the matching private key. HORUS validates the CSR and issuer constraints, then asks ANUBIS to sign. The result includes the certificate, public metadata and serial number.

Renewal issues a replacement certificate. It marks the prior record superseded but does not revoke it; use the explicit revoke action when immediate invalidation is required. Revocation accepts an RFC 5280 reason code. HORUS refreshes CRL state and serves signed CRL and OCSP responses for managed authorities.

## Configure ACME DNS-01

1. Store a scoped Cloudflare DNS token in ANUBIS.
2. Create a HORUS ACME account using the Let's Encrypt staging or production directory and confirm its terms.
3. Add a Cloudflare DNS provider with the zone and ANUBIS secret reference.
4. Submit a CSR through the account/provider pair to issue or renew.

The dashboard does not reveal the referenced DNS token. The API must have outbound HTTPS to the ACME directory and Cloudflare API, plus DNS resolution to check propagation. Current DNS automation supports Cloudflare.

## Kubernetes delivery

Use a `RivergateCertificate` resource for unattended certificate lifecycle. The Operator generates the leaf key and CSR in the cluster, requests issuance through the HORUS API using its mapped machine identity, writes a TLS Secret, and renews before expiry. The dashboard manages the issuer and policies; the Operator owns reconciliation and Kubernetes Secret delivery.

See the [HORUS PKI operations guide](horus-pki.md) for authorization roles, API paths, CA setup examples, public CRL/OCSP endpoints and production exercises.
