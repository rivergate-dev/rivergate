# Rivergate product scope and roadmap

**Status:** Product direction accepted. The implementation status below reflects the current repository and developer-reported verification; it is not an independent security sign-off.

## Product shape

Rivergate is one self-hosted secrets-management platform, implemented as a modular Go monolith with separately scalable API and worker processes. ANUBIS and THOTH are capabilities within one product and one dashboard. Component source is split across repositories, while those capabilities remain part of the same platform.

- **ANUBIS — Secrets Management and KMS:** tenant-scoped secrets, encrypted immutable versions, metadata, retrieval, updates, rollback, access policies, key hierarchy, and incremental delivery, rotation, dynamic credential and workload-identity capabilities. Internal key management protects Rivergate's stored secrets. Customer-facing KMS APIs require a separate design and must not be advertised before implementation, authorization, audit, testing and documentation are complete.
- **THOTH — Observability:** actual Rivergate service health, structured logs, metrics, traces, API and dependency health, worker/job health, and later supported integrations. Telemetry never contains secret values, credentials, private keys, user IDs, individual secret identifiers or other sensitive/high-cardinality attributes. THOTH is separate from the durable security audit record.
- **Platform administration:** bootstrap/recovery, OIDC configuration, Rivergate identity mapping and authorization, system configuration and essential audit records remain platform capabilities. Rivergate is not an identity provider.

The initial dashboard uses ANUBIS and THOTH as sections of the unified Rivergate interface. Do not add placeholder pages or imply that planned KMS, rotation, observability, or integration features are already operational.

## Tenant and key boundaries

The deployment is the platform boundary. An organization is the customer/tenant boundary; it owns projects, membership, policies, audit scope and its cryptographic boundary. Projects represent that organization's products or applications. Environments belong to projects, and secrets and immutable versions belong to environments. A human OIDC identity may belong to multiple organizations with independent Rivergate roles and policies.

OIDC issuer and subject identify a human in Rivergate. A Keycloak realm is an identity-provider boundary, not a Rivergate tenant: one realm may serve multiple Rivergate organizations, and separate realms do not replace Rivergate tenant authorization. OIDC groups or frontend claims are not the authorization authority. The backend evaluates Rivergate memberships, roles and policies for every protected request.

ANUBIS uses internal key management to protect stored secrets. Customer-facing KMS operations are a distinct API capability and remain unavailable until a separate design approval plus implementation, authorization, audit, tests and documentation. Secret rotation and cryptographic key rotation are separate ANUBIS workflows. Neither gets a separate mythology-named module.

## Human identity and recovery contract

1. First-run setup creates one local bootstrap administrator and supplies a generated or operator-provided initial password through a protected channel. Store an Argon2id verifier only and require a password change at first sign-in.
2. The local administrator configures a standards-based OIDC provider. Keycloak is recommended for self-hosting; Rivergate must not depend on Keycloak-specific behavior. Encrypt the client secret at rest using the configured key provider.
3. The administrator verifies that an OIDC identity has successfully received Rivergate system-admin access. Rivergate maps exact `(issuer, subject)` identities to Rivergate roles and organizations; email never auto-links identities or grants privileges.
4. After that verification, disable local password login for normal use. Keep the bootstrap identity and recovery capability, but require an explicit trusted out-of-band operator action to activate recovery. An OIDC outage never activates it automatically.
5. Recovery is enabled only by an out-of-band `recovery-admin` CLI action after OIDC-admin handoff. It defaults to 15 minutes and cannot exceed one hour. Every activation, recovery login/use and operator closure is durably audited; sessions are revoked at activation/deactivation, and deactivation also revokes local API tokens. Expiry is enforced automatically, and an administrator must close an expired activation before starting another. Change the bootstrap password, review audit events and verify OIDC administration after recovery. A permanently enabled local-admin backdoor is prohibited.

Recovery does not bypass Rivergate authorization, tenant isolation or ADR-0006's fail-closed audit requirement for secret reads. Audit alert delivery is not implemented and must not be implied.

## Scope boundaries

- Keep secret/key rotation and KMS inside ANUBIS; do not create KHEPRI or a separate KMS module.
- Do not build a Rivergate identity provider or general local-user management.
- Keep essential application audit security in the foundation; OSIRIS is not required for it.
- Do not implement HORUS (PKI/certificate lifecycle) or OSIRIS (expanded security posture/compliance) in the current roadmap.
- Do not create premature microservices, independent module repositories, or backup/DR god-name modules.
- Do not claim post-quantum security based only on adding a post-quantum algorithm. Assess maturity, interoperability and use case before adoption.
- Do not start customer-facing KMS APIs, HORUS or OSIRIS work without the required separate approval.

## Roadmap and repository status

| Phase | Scope | Current status |
|---|---|---|
| 0 | Architecture, ADRs, custody and tenant-boundary decisions | Documented. Key custody, hierarchy, audit integrity and fail-closed read decisions are recorded. |
| 1 | Go/web foundation, configuration, PostgreSQL/Redis, migrations, logging, CI, Compose, health and test infrastructure | Developer-reported complete. Preserve and extend existing work. |
| 2 | Security foundation: crypto/key hierarchy, audit, authentication, authorization, tenant isolation and bootstrap | Security foundations plus local password bootstrap, forced change, encrypted OIDC administration, identity grant and bounded recovery implementation are in the repository. Manual test results, independent security review, findings and sign-off evidence remain open. |
| 3 | ANUBIS core: organizations, projects, environments, secrets, versions, retrieval, updates, rollback, metadata, policies and audit | Implemented in the repository; developer-reported tests, lint, build and Compose validation passed. Do not repeat this phase. |
| 4 | ANUBIS REST/OpenAPI, Go CLI, Go SDK, developer docs and authentication/authorization flows | Implementation is present, including the public local/OIDC identity endpoints. Manual verification is pending. |
| 5 | ANUBIS management dashboard and platform administration | Implementation present; manual verification pending. Includes local bootstrap sign-in and forced password change, OIDC sign-in/configuration and identity administration, organization/project/environment workflows, secret versions/reveal/rollback/deletion, membership and policy views, key metadata, audit events and live health overview. Recovery remains available only through `recovery-admin`. No placeholder pages or synthetic metrics. |
| 6 | ANUBIS KMS, rotation and dynamic secrets | Core internal implementation is present. The developer reported the main automated checks passing on 2026-12-04. A dedicated scheduler integration test covering due request creation, duplicate suppression and audit-chain integrity passed in the isolated PostgreSQL integration run on 2026-12-05. Disposable root rotation, full schedule workflow, provider-target, worker-restart, audit-failure and recovery exercises remain unverified. Static schedules request a user/provider replacement and do not modify external credentials. DEK-compromise re-encryption, additional credential providers and key retirement remain open. Customer-facing KMS APIs require a separate design and explicit approval. |
| 7 | Kubernetes Operator for authorized secret delivery/synchronization | In progress. ADR-0007's direct issuer/JWKS validation, explicit cluster/namespace/ServiceAccount principal mapping, five-minute opaque Rivergate token exchange, and TokenReview deferral are accepted. API trust/exchange, machine-only membership, scoped secret authorization, namespaced CRDs/controller, reconciliation and Helm packaging are implemented. Unit, workload database integration, envtest, Kind RBAC checks and an Operator chart rollout were developer-reported passing on 2026-12-04. Real Kind token exchange and secret delivery, source-update/revocation behavior, and upgrade/recovery exercise remain open. Certificate lifecycle remains future HORUS scope. |
| 8 | THOTH observability | Implementation complete. The developer reported `make test`, `make test-integration`, `make lint`, `make build`, and `docker compose config --quiet` passing on 2026-12-04. Local Compose telemetry smoke and dashboard review remain pending. API/worker HTTP metrics, runtime collectors, PostgreSQL query/pool telemetry, Redis command/pool telemetry, key/lease rotation job outcomes and durations, aggregate rotation state, OTLP/HTTP logs/metrics/traces, Prometheus scrape, structured stdout logs and a system-admin health/alert view are implemented. Telemetry uses bounded labels and excludes secret material; it remains separate from durable audit. Historical storage, notification delivery and Operator reconciliation telemetry remain later work. |
| Final hardening and release | Compose and external dependencies, Helm, HA/scaling, security/performance review, upgrades/rollback, backup/restore validation, documentation and release automation | Initial API/worker/dashboard application chart is now present alongside the Operator chart; chart lint/render passed on 2026-12-05. Live install/upgrade/recovery evidence remains open; HA/scaling, independent security/performance review, backup/restore validation, and release automation remain release gates. |
| Later | HORUS PKI/certificate lifecycle and OSIRIS expanded auditing/compliance integrations | Reserved only. HORUS may cover ACME/Let’s Encrypt and future certificate-controller work; OSIRIS may integrate tools such as Trivy, kube-bench, Falco and Kubescape. Do not implement without an explicit roadmap change. |

The repository already contains Phase 3 and Phase 4 implementation work even though earlier plans identified Phase 2 review gates before Phase 3. Record that the user explicitly authorized progress before those gates; do not misrepresent the review or bootstrap/OIDC smoke as complete. Before closing Phase 2, complete the disposable smoke and independent review, address findings, run relevant checks, and record evidence. Phase 5 checks were developer-reported passing on 2026-12-04; manual workflow review remains open. Phase 6's automated suite was developer-reported passing on 2026-12-04; its disposable operational exercises and independent review remain open. Customer-facing KMS APIs are not authorized by starting Phase 6 and require a separate design approval.

### Latest automated verification

On 2026-12-05, the implementation agent ran and passed `make test`, core lint/build, the PostgreSQL/Redis integration suite (including the static rotation schedule test) against a disposable Compose project, Operator test/lint/build, CLI test/lint/build, SDK test/lint, deployment Compose configuration validation, and lint/render for both Helm charts. The production dashboard image built and served its static page and health route in a temporary container. These checks do not close the OIDC/recovery browser smoke, live Kind delivery and upgrade exercise, full THOTH Compose review, application-chart cluster install, or independent security review.

## Definition of done

A milestone is complete only when its documented architecture matches the implementation, backend authorization and tenant isolation are enforced, sensitive data is protected, audit and failure behavior are durable, relevant tests pass, telemetry excludes sensitive data, docs and deployment configuration are present, and recovery behavior is understood. Do not claim feature completion from process startup or placeholder pages alone.
