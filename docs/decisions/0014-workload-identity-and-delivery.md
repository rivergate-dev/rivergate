# ADR-0014: Workload identity and secret delivery

- **Status:** Product direction accepted by owner on 2026-12-06; provider-neutral implementation contract and AWS proof protocol proposed
- **Date:** 2026-12-06

## Context

ANUBIS currently supports a Kubernetes Operator with projected ServiceAccount JWT validation and a five-minute Rivergate token exchange. Rivergate must also serve applications running on AWS, GCP, Azure, Kubernetes, and container platforms. A workload should authenticate as the runtime identity assigned by its execution platform. A GitHub repository is a source-code identity; GitHub Actions may be a separately trusted deployment identity, but an application's runtime must not depend on GitHub to fetch its secrets.

The provider proof differs by platform. Some runtimes issue OIDC JWTs; AWS role identity may require a signed STS identity request or a runtime-issued web-identity token. These proofs cannot be accepted safely through one generic JWT rule. The trust adapters, audience rules, subject mapping, revocation behavior, and cloud account boundaries need provider-specific design.

## Product direction

Build this as an ANUBIS capability:

**ANUBIS → Workload Identity → Secret Delivery**

Keep Rivergate's authorization model authoritative. A provider proves a workload identity; it does not grant secret permissions. Each verified workload maps to a distinct Rivergate machine principal. Rivergate administrators grant that principal explicit project, environment, or secret policies. Provider claims such as repository, service account, role, namespace, or cloud project may constrain identity mapping, but must not become implicit Rivergate access grants.

## Delivery methods

1. **SDK:** application code obtains a proof using the platform's native runtime identity mechanism, exchanges it for a short-lived Rivergate token, then retrieves allowed values directly. The SDK must not require a permanent Rivergate token in production workloads.
2. **Agent:** a local Rivergate agent obtains and renews a short-lived workload token and delivers values through a local-only interface or protected files. It must not expose an unauthenticated network endpoint or put plaintext in logs, status, or telemetry. The agent contract and file/socket lifecycle remain open design items.
3. **Kubernetes Operator:** retain the existing reconciler as the Kubernetes synchronization method. Evolve it to use the common machine-principal and policy model without weakening its explicit cluster/namespace/ServiceAccount mapping or namespaced RBAC.

## First cloud adapter: AWS

AWS is the first cloud provider after the shared workload identity contract. The initial adapter should authenticate AWS roles by having the client sign an STS `GetCallerIdentity` request with its normal AWS credential provider chain. The signed request includes a fresh, one-use Rivergate challenge in a signed header. Rivergate validates the request by forwarding it to an AWS STS endpoint constructed from a validated AWS region using a supported endpoint resolver; it must never forward a client-supplied arbitrary URL. Rivergate then maps the returned AWS account and role identity to an explicitly configured machine principal. The AWS secret access key is never sent to Rivergate.

This role proof can use temporary credentials supplied to EC2 instance profiles, ECS task roles, EKS Pod Identity, or EKS IRSA. Configure a dedicated role for each workload trust boundary. Rivergate does not accept an IAM user as an application runtime identity. Bind the mapping to the AWS account and stable role identity, not only a session name. The proof establishes control of AWS credentials for the mapped role; it does not independently prove which process or host currently holds those credentials. If role credentials are copied or stolen, they remain usable until AWS expires or revokes them. AWS IAM permission to call `GetCallerIdentity` is not a Rivergate permission grant; Rivergate's own mapping and secret policies remain authoritative.

The STS validation approach follows the established signed-request exchange pattern: [AWS STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html), [AWS SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html), and the [HashiCorp AWS auth method's replay defense](https://developer.hashicorp.com/vault/docs/auth/aws). Product-specific challenge storage, AWS partition/region support, unique role binding, and failure behavior must be designed and tested before implementation.

## Integration targets

| Platform | Runtime identity source | Intended use |
|---|---|---|
| AWS | EC2 instance profile, ECS task role, EKS Pod Identity or IRSA role | First cloud adapter: SDK or agent signs a challenged STS identity request using temporary role credentials. |
| GCP | Compute Engine, GKE Workload Identity, Cloud Run service identity | SDK or agent using the runtime service identity. |
| Azure | Managed identity for Azure-hosted applications | SDK or agent using the assigned managed identity. |
| Kubernetes | Projected ServiceAccount identity | Existing Operator delivery; later SDK/agent delivery can share the trust mapping. |
| Docker | Identity supplied by the host runtime, such as ECS, Cloud Run, or Kubernetes | Container apps inherit their orchestrator's runtime identity. Standalone Docker must use an explicitly configured agent or trusted identity source, not a baked-in Rivergate token. |
| GitHub | GitHub Actions OIDC claims for a repository, ref, environment, and workflow | Optional short-lived deployment identity. It is not an application runtime identity and must not be the source that deployed applications depend on. |

## Security invariants

- Validate provider signatures, exact issuer/provider account, intended audience, timestamps, and provider-specific identity claims. Never use arbitrary issuer/JWKS URLs supplied by a workload. Protect trust configuration as system administration and audit every change.
- Map verified identities to stable, non-human Rivergate principals. Do not infer tenant membership or permissions from mutable display claims, tags, repository names, or cloud role names alone.
- Issue opaque, short-lived, revocable Rivergate access tokens only after the identity exchange audit commits. Store token verifiers only. Revoke active tokens when the associated trust or mapping is disabled or changed.
- Authorize every secret read with Rivergate's current scoped policy and commit the success audit before returning plaintext. Tokens never carry a stale copy of secret permissions.
- Keep provider proofs, Rivergate tokens, secret values, and identity-derived sensitive data out of logs, traces, metrics, URLs, durable queues, and container images.
- Workloads must fail closed when proof validation, Rivergate authorization, or the required audit write fails. Do not silently fall back to personal API tokens.
- Runtime workloads connect to Rivergate directly or through the local agent using their runtime identity. GitHub repository or Actions availability is not a runtime dependency.

## Decisions still required before implementation

- Define proof validation and account/role binding for each provider. AWS is the first cloud adapter and the challenged STS role proof is the current proposal. For GCP and Azure, specify accepted token issuers, audiences, claims, signing-key sources, and refresh behavior.
- Define the provider-neutral trust and mapping API/schema while preserving compatibility with the current Kubernetes routes and persisted trust records.
- Define SDK credential-source interfaces and token refresh behavior. Decide whether agents deliver through Unix sockets, loopback HTTP with peer authentication, protected files, or more than one method.
- Decide whether GitHub Actions deployment identity belongs in the first increment or a later, separate adapter. Its accepted repository/ref/environment/workflow claims and permissions must not be conflated with runtime identities.
- Define Docker support for standalone hosts where no cloud or Kubernetes workload identity is available. Do not introduce static Rivergate credentials as the default bootstrap mechanism.

## Consequences

Rivergate gains a reusable identity-to-machine-principal-to-policy path for application workloads, while keeping secret delivery methods replaceable. The existing Kubernetes integration is the first concrete adapter, not the complete workload-identity product. AWS is the next adapter; its proof protocol, common trust API/schema, SDK credential sources, and agent contract remain unimplemented. GCP, Azure, and GitHub deployment identity follow as separately designed adapters.
