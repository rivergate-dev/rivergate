# ADR-0007: Kubernetes workload identity

- **Status:** Proposed; trust contract approval required before operator implementation
- **Date:** 2026-12-04

## Context

An operator must fetch only authorized values without long-lived tokens in CRDs. Rivergate may run outside the workload cluster and cannot assume direct Kubernetes API access.

## Decision

Use short-lived projected ServiceAccount tokens with an explicit audience. Rivergate accepts a configured cluster issuer/JWKS trust and verifies issuer, signature, audience, expiry and workload identity; a TokenReview integration may be supported where issuer validation is unavailable. Map namespace/service-account identity to narrow Rivergate machine permissions. The operator writes only target Kubernetes Secret values and non-sensitive status.

## Consequences

Requires cluster issuer configuration, audience agreement, trust rotation and an API token-exchange contract. TokenReview mode requires server-to-cluster credentials and connectivity. The choice of supported trust modes and claim mapping must be settled before CRD/API implementation. Kubernetes Secret payload remains visible to authorized cluster principals and should be encrypted at rest by Kubernetes.
