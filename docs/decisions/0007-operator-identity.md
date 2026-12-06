# ADR-0007: Kubernetes workload identity

- **Status:** Accepted; initial Phase 7 trust contract approved by product owner on 2026-12-04
- **Date:** 2026-12-04

## Context

The Phase 7 Kubernetes Operator must fetch only values authorized for a workload without placing long-lived Rivergate tokens or secret values in CRDs. Rivergate may run outside the workload cluster and must not assume access to the Kubernetes API. Workload identity therefore needs a defined issuer trust model, audience, identity mapping, token lifetime and revocation behavior before a CRD or controller contract is implemented.

## Decision

Implement the following initial trust contract:

1. **Workload credential:** A workload presents a short-lived projected Kubernetes ServiceAccount JWT with an explicit Rivergate audience. CRDs never contain a JWT, Rivergate bearer token, client secret or private key.
2. **Trust mode:** Rivergate validates the JWT directly using an administrator-configured cluster identifier, exact issuer and JWKS endpoint. Validation requires a valid signature, exact issuer and audience, valid `exp`/`nbf`, and a Kubernetes workload subject with namespace and ServiceAccount identity. Configuration and JWKS retrieval use HTTPS, with bounded caching and key refresh for rotation. There is no implicit issuer discovery or silent trust fallback.
3. **Identity mapping and scope:** Rivergate administrators explicitly map the trusted `(cluster ID, namespace, ServiceAccount UID/name)` identity to a machine principal. The principal joins an organization with the membership-only `machine` role, which grants no actions. Administrators grant any required access only with scoped project/environment/secret policies. JWT groups, email, other mutable claims, and CRD-selected scopes cannot expand permissions.
4. **Rivergate authorization token:** After successful JWT validation and exact machine-principal mapping, Rivergate exchanges the projected JWT for a short-lived opaque Rivergate bearer token. The lifetime is five minutes. The token is bound to the mapped machine principal, is revocable, and is held in operator memory only. Rivergate persists only the token verifier and non-secret lifecycle metadata. The operator refreshes it using a still-valid projected JWT; if exchange fails, secret retrieval fails closed. Durable audit commit is required before the token is returned.
5. **TokenReview:** Kubernetes TokenReview is out of scope for the first increment. It requires Rivergate-held reviewer credentials and network access to the workload cluster. Supporting it later requires a separate reviewed trust-mode decision; implementations must not silently fall back between direct JWT validation and TokenReview.
6. **Delivery boundary:** The operator retrieves only the authorized secret path through the public Rivergate API and writes the selected values to the target Kubernetes Secret. CRD status, events, logs and errors contain only sanitized, non-secret metadata. Kubernetes Secret values are visible to principals with sufficient Kubernetes or node access; deployments must enable Kubernetes encryption at rest and least-privilege RBAC.

Any later change to these choices, including use of TokenReview or direct use of projected JWTs as Rivergate API credentials, requires a new review and updates to this ADR and affected architecture documentation first.

## Consequences

The selected contract requires cluster issuer/JWKS registration, audience agreement, bounded JWKS rotation behavior, machine-principal provisioning and an auditable token-exchange/revocation contract. Rivergate must enforce policy on every secret operation and must not derive tenant scope from CRD fields. The operator remains a public API client and has no database access. A deployment whose issuer/JWKS is unavailable cannot establish a new Rivergate token until trust material is refreshed; it must not weaken validation to recover availability.

This decision does not define customer-facing KMS APIs, grant permission to store secret values in CRDs, or make Kubernetes Secrets invisible to cluster administrators. See the [operator architecture](../../../rivergate-operator/docs/architecture.md) for the proposed resource and reconciliation design.

This is the Kubernetes-specific first workload adapter. Provider-neutral workload identity and secret delivery across SDK, local agent, AWS, GCP, Azure, Docker-hosted applications, and optional GitHub deployment identity are covered separately by [ADR-0014](0014-workload-identity-and-delivery.md). Nothing in this Kubernetes trust contract makes GitHub a runtime dependency.
