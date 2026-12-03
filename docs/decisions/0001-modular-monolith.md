# ADR-0001: Modular monolith with separate runtime processes

- **Status:** Proposed
- **Date:** 2026-12-04

## Context

Rivergate has multiple domains, but no existing codebase or deployment history. Premature services add network, consistency and operational complexity to security-sensitive workflows.

## Decision

Use one modular Go codebase with explicit domain/application/infrastructure boundaries. Run API and worker as separate process roles (and optionally migration as a one-shot command), packaged independently for scaling. Dashboard and operator are independent clients. Keep domain interfaces suitable for later extraction, without designing distributed transactions now.

## Consequences

Shared types and transactions are simple initially; modules require dependency discipline and ownership boundaries. API and workers share a release train until scale/ownership needs justify extraction. No client accesses the database directly.
