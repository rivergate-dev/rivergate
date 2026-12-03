# ADR-0005: Tenant isolation and key scope

- **Status:** Approval required on key isolation boundary
- **Date:** 2026-12-04

## Context

Every request must enforce organization boundaries in application policy and data queries. Cryptographic scope determines blast radius, KMS cost and recovery complexity.

## Proposed baseline

Use organization ownership on every tenant row, composite foreign keys, explicit org-scoped SQL predicates, and authorization in every use case. Optionally add RLS as defense in depth with a non-owner runtime role; do not rely on RLS alone. Use a project-scoped logical KEK boundary and a fresh DEK per secret version. AAD binds every ciphertext to org, project, environment, secret and version.

## Approval required

Choose whether a project-scoped KEK is acceptable at launch or each organization must have a distinct KEK (or customer-controlled key) from day one. Project scope reduces blast radius and simplifies policy; organization scope better matches tenant independence and KMS billing/admin expectations. The recommendation is project-scoped wrapping keys with per-org separation available through key-provider mapping, pending product/security approval. Also confirm whether RLS is a launch requirement or optional defense in depth.

## Consequences

Changing KEK scope after data exists requires key rewrap and careful tenant migration. This decision affects schema, provider interface, KMS permissions, backups and isolation tests.
