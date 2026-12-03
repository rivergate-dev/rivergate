# Kubernetes Operator architecture

**Status:** Phase 0 proposal. Operator implementation is a separate milestone and must use Kubebuilder v4/controller-runtime, not a handwritten controller loop.

## Boundary and responsibilities

The operator is an API client. It authenticates Kubernetes workloads to Rivergate, retrieves only values authorized by Rivergate, writes target Kubernetes Secrets, reconciles refresh and deletion policy, and publishes non-sensitive status. It never accesses PostgreSQL, runs business policy locally, or persists source values in CRDs, logs, events, or status. One management dashboard remains the product UI; Kubernetes users interact through CRDs and Rivergate API.

## Initial API refinement

- `RivergateStore` (namespaced) defines server URL, trust configuration, auth method and local service account reference. It contains no access token or secret value.
- `ClusterRivergateStore` is optional and cluster-scoped. Cluster-scoped references must be explicitly allowed by namespace policy; do not let arbitrary namespaces bind to a privileged store.
- `RivergateSecret` names a store, organization/project/environment/secret path or stable secret ID, refresh interval, target Secret name/type, allowed key mapping, and creation/deletion policy.
- Status contains observed generation, sync condition, last successful sync time, source version identifier, retry-after/error category and sanitized message. It never contains values, tokens, full provider responses or secret-derived hashes.

Validate API schema for path syntax, durations, key mapping, size and mutually exclusive fields. Prefer immutable store identity references or generation-tracked updates so controller changes are predictable.

## Workload identity

Use projected short-lived Kubernetes ServiceAccount tokens with an explicit audience. Rivergate verifies issuer, signature, audience, expiry and namespace/service-account identity against configured cluster trust, or uses a configured TokenReview integration where direct verification is not available. Bind the resulting machine identity to explicit organization/project/environment/path permissions. Do not accept a long-lived bearer token embedded in CR spec. Store-level auth supports issuer/CA references without embedding private key material.

## Reconciliation flow

1. Resolve store and referenced ServiceAccount; validate scope and current generation.
2. Obtain a short-lived projected token; exchange it for short-lived Rivergate authorization or use it directly if the API supports that contract.
3. Fetch only the specified authorized secret value through the public API with strict timeout, response cap and no shared cache.
4. Create/update target Kubernetes Secret using a narrow field mapping. Record source version and success time only in status. On unchanged version, avoid unnecessary writes and workload rollouts.
5. On API failure, preserve last-known-good target according to configured policy, set a sanitized condition, use bounded exponential backoff, and honor API rate limits/Retry-After.
6. On deletion, apply explicit policy: retain target, delete target if controller-owned, or orphan. Owner references are used only for same-namespace owned resources; cross-namespace references are prohibited.

Kubernetes Secrets necessarily contain plaintext at the API layer. Require customers to enable Kubernetes encryption at rest, limit etcd and API access, use namespace-scoped RBAC, and protect node access. No design can conceal the delivered value from a sufficiently privileged cluster administrator.

## RBAC and controller safety

Grant read access only to Rivergate CRs and referenced ServiceAccounts; write only target Secrets and owned status/finalizers. Do not grant broad read of all Secrets. Separate cluster-scoped permissions behind an opt-in role/chart setting. Avoid logging Kubernetes Secret objects or diffs. Work queues are rate-limited; reconciliation is idempotent, cancellation-aware and bounded. Do not trigger rollouts unless configured and source version changed.

## Packaging and tests

Generate CRDs/RBAC with Kubebuilder v4/controller-tools. Package manager, CRDs, samples and RBAC in Helm with CRD upgrade notes. Test pure reconciliation logic, API error/retry behavior, deletion policy, status sanitization, envtest API behavior, Kind integration, upgrade and outage recovery. Verify least-privilege rendered RBAC and audit events for each delivered value.
