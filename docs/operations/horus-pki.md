# HORUS — PKI & Certificate Management Operations

HORUS manages CA policy, public certificates and their lifecycle. ANUBIS performs private-key operations. PostgreSQL stores public certificate material and opaque ANUBIS key references; it does not store plaintext CA keys.

## First-version scope

- P-256 software-backed root and intermediate CAs. ANUBIS encrypts each CA private key and wraps its DEK with the active project key.
- Project-scoped issuer policy for DNS suffixes, IP CIDRs, email domains, EKUs and maximum validity.
- Certificate inventory, replacement, explicit revocation, generated CRLs and OCSP responses for Rivergate-managed CAs.
- Let's Encrypt production/staging through Cloudflare DNS-01. The Cloudflare token is referenced from an ANUBIS secret.
- External CA public-certificate import. HORUS does not yet call external CA signing APIs.
- Kubernetes Operator issuance and renewal into namespaced TLS Secrets.

HSM-backed keys, offline-root ceremonies, additional DNS integrations and arbitrary ACME directories are not implemented. CA and certificate workflows are available in the HORUS dashboard. See [the dashboard guide](horus-dashboard.md) and [ADR-0015](../decisions/0015-horus-pki.md) for scope and rollout decisions.

## Deployment

Run the standard Rivergate migration job so migration `000021_horus_pki.sql` is applied before deploying the API. Existing API instances do not run migrations at startup. Set `PUBLIC_BASE_URL` to the public Rivergate API origin (HTTPS in production); HORUS embeds the issuer's CRL and OCSP endpoint URLs in internally issued leaf certificates. The signing-key DEK is wrapped with the active project key, so project-key rotation automatically includes HORUS keys; keep the configured root-key provider and its recovery material available. Follow [key hierarchy operations](key-hierarchy-rotation.md) and [external root KMS configuration](external-root-kms.md).

HORUS authorization uses the project roles `certificate_manager`, `certificate_issuer` and `certificate_reader`. Owners and administrators have full certificate permissions. Managers can administer CAs and issue; issuers can issue and read; readers can only read. Machine identities may use only issue routes and still need the project's certificate issue policy.

## Private CA setup

Create a root CA at:

```text
POST /api/v1/organizations/{organization}/projects/{project}/certificate-authorities
```

Example policy:

```json
{
  "name": "payments-root",
  "common_name": "Payments Root CA",
  "validity_days": 3650,
  "path_length": 1,
  "policy": {
    "max_validity_days": 397,
    "allowed_dns": ["payments.example.com"],
    "allowed_eku": ["server_auth", "client_auth"],
    "required_eku": [],
    "allow_ip": false,
    "allow_email": false
  }
}
```

Create an intermediate under `/certificate-authorities/{ca}/intermediates`. Its policy must be no wider than its parent's, and its path length must be smaller. Issue with a signed PEM CSR at `/certificate-authorities/{ca}/certificates`; callers retain their leaf private key. HORUS validates the CSR SANs and requested purpose against the issuer policy before asking ANUBIS to sign.

To disable issuance, set the CA status to `disabled`. Destroying an ANUBIS CA key is permanent; HORUS rejects destruction while the CA has live certificates or non-destroyed children. Public CA certificates are available at `/api/v1/public/certificate-authorities/{ca}/certificate`.

## Revocation and status

Revoke a certificate at `/certificates/{certificate}/revoke` with an RFC 5280 CRL reason code from 0 through 10, excluding 7. HORUS updates the inventory and invalidates the cached CRL. `/api/v1/public/certificate-authorities/{ca}/crl` returns a newly signed DER CRL when needed. `/api/v1/public/certificate-authorities/{ca}/ocsp` accepts a DER OCSP request and returns a signed response.

Renewal creates a replacement certificate and marks the prior inventory row superseded. Superseded certificates are not represented as revoked; clients that need immediate invalidation must explicitly revoke them. CRL and OCSP publication are served by the API, so configure their public base URL/reachability at relying parties outside Rivergate.

## Let's Encrypt DNS-01

1. Store a least-privilege Cloudflare DNS API token as an ANUBIS secret of type `api_key`. Restrict it to DNS edit on the intended zone.
2. Register a HORUS ACME account at `/acme/accounts`, using the exact Let's Encrypt production or staging directory URL and explicit terms agreement. The account signing key is protected by ANUBIS.
3. Configure a DNS provider at `/dns-providers/cloudflare` with the ANUBIS environment/secret IDs and the Cloudflare zone ID/name.
4. Request a `server_auth` certificate using a CSR at `/acme/accounts/{account}/dns-providers/{provider}/certificates`. HORUS enforces the provider zone, creates and checks DNS-01 TXT records, waits for the ACME order, verifies the certificate chain and cleans up challenge records.

The API service needs outbound HTTPS access to the configured Let's Encrypt directory and `api.cloudflare.com`, plus DNS TXT resolution for propagation checks. ACME challenge issuance is synchronous and can take several minutes. The staging environment is useful for configuration exercises; its certificates are not publicly trusted. Explicit ACME revocation uses the account key.

## Kubernetes certificates

Install the `rivergate-operator` chart with the workload identity trust settings already used by `RivergateSecret`. Apply `RivergateCertificate` from the Operator examples. Set either `caID` for an internal CA or both `acmeAccountID` and `dnsProviderID` for ACME. The controller generates a P-256 leaf key and CSR in the cluster; it installs the certificate chain and key into a namespaced Kubernetes TLS Secret. The key is never stored in the custom resource or its status. Configure the Operator ServiceAccount's machine identity with certificate issue permission and restrict its namespace RBAC to the intended TLS Secrets.

Renewal is scheduled from the certificate expiry and `renewBefore`. `deletionPolicy: Retain` preserves the target Secret when the custom resource is deleted; `Delete` removes only the Secret owned by that resource.

## Production review

Before production issuance, exercise CA creation and recovery from backup, project-key rotation, policy denial, renewal, explicit revocation, CRL/OCSP freshness, ACME staging and production orders, DNS cleanup after failure, and Operator renewal/upgrade in a disposable environment. The first-version root is online and software-backed. Use an independently controlled external CA if policy requires an offline root or hardware custody; HORUS can import its public certificate but cannot yet request signatures from it.
