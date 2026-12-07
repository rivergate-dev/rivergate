# Phase 3 core secrets API

**Status:** Phase 3 implementation and developer-reported verification complete. This file explains resource behavior; the canonical Phase 4 OpenAPI 3.1 contract is [`../../api/openapi.yaml`](../../api/openapi.yaml).

All resource routes use `/api/v1` and accept either an active OIDC browser session or a valid personal bearer token. Browser-session mutations require the session CSRF cookie and matching `X-CSRF-Token` header; bearer requests do not use CSRF. Responses use `Cache-Control: no-store`. Values are accepted only in JSON request bodies and never appear in metadata/list responses, audit records, error messages, or application logs.

## Organization and access control

| Method and path | Permission | Behavior |
|---|---|---|
| `GET /organizations` | active membership | List active organizations for the caller. |
| `POST /organizations` | system identity administration | Create an organization, assign the caller as initial owner, and initialize its organization KEK. |
| `GET /organizations/{org}` | organization metadata read | Read the organization record. |
| `PUT /organizations/{org}` | organization management | Update the display name; the slug and identifier are immutable. |
| `GET /organizations/{org}/members` | organization management | List active and suspended memberships with identity display metadata. |
| `POST /organizations/{org}/members` | organization management | Grant or update an organization role for an existing OIDC identity (`principal_id`, `role`). |
| `DELETE /organizations/{org}/members/{principal}` | organization management | Suspend a member and revoke all of their organization/project/environment/secret policy bindings. The last active owner cannot be removed. |
| `GET /organizations/{org}/policies?scope_type=...&scope_id=...` | organization policy management | List scoped bindings for a project, environment, or secret. |
| `POST /organizations/{org}/policies` | organization policy management | Grant/reactivate a scoped binding (`principal_id`, `scope_type`, `scope_id`, `role`). The principal must already be an active organization member. |
| `DELETE /organizations/{org}/policies/{binding}` | organization policy management | Revoke a scoped binding. |

Organization policy managers are organization owners and admins. Organization membership roles remain managed through the members routes. Scoped policy roles apply at the named scope and inherit down the resource tree: project bindings apply to its environments and secrets; environment bindings apply to its secrets; secret bindings apply only to that secret. Policy evaluation is default-deny and tenant-scoped. There is no policy binding for a different organization through these routes.

Kubernetes machine principals must join with the membership-only `machine` role, which grants no actions and cannot create an organization-wide policy binding. Grant their read access through a scoped `secret_reader` policy, preferably on the individual secret.

## Projects, environments, and secrets

| Method and path | Permission | Behavior |
|---|---|---|
| `GET /organizations/{org}/projects` | metadata read | List active projects. |
| `POST /organizations/{org}/projects` | organization management | Create a project and its project encryption key. |
| `GET /organizations/{org}/projects/{project}` | metadata read | Read a project record. |
| `PUT /organizations/{org}/projects/{project}` | project management | Update project display name and description. |
| `DELETE /organizations/{org}/projects/{project}` | project management | Soft-delete the project. Descendant resources become unavailable; encrypted data is retained. |
| `GET /organizations/{org}/projects/{project}/environments` | metadata read | List active environments. |
| `POST /organizations/{org}/projects/{project}/environments` | project management | Create an environment. |
| `GET /organizations/{org}/projects/{project}/environments/{environment}` | metadata read | Read an environment record. |
| `PUT /organizations/{org}/projects/{project}/environments/{environment}` | environment management | Update the environment display name. |
| `DELETE /organizations/{org}/projects/{project}/environments/{environment}` | environment management | Soft-delete the environment. Its secrets become unavailable; encrypted data is retained. |
| `GET /organizations/{org}/projects/{project}/environments/{environment}/secrets` | metadata read | Cursor-paginated metadata; `limit` is capped at 100 and `cursor` is the last returned secret ID. |
| `POST /organizations/{org}/projects/{project}/environments/{environment}/secrets` | secret write | Create a secret and immutable version 1. Returns metadata only. |
| `GET .../secrets/{secret}` | metadata read | Return metadata and current version number only. |
| `PUT .../secrets/{secret}` | secret write | Replace metadata/value and append a new immutable version. |
| `DELETE .../secrets/{secret}` | secret write | Soft-delete the secret; retained versions remain in PostgreSQL. |
| `GET .../secrets/{secret}/versions` | metadata read | List version IDs/numbers and creator/timestamp metadata; `before` and `limit` paginate history. |
| `GET .../secrets/{secret}/versions/{version}` | secret-value read | Decrypt an explicitly selected version and return its value. |
| `GET .../secrets/{secret}/value` | secret-value read | Decrypt and return the current version's value. |
| `POST .../secrets/{secret}/rollback` | secret-value read and secret write | Re-encrypt the selected historical value as a new current version; history is not rewound or overwritten. |

Secret bodies contain `name`, `type`, `value`, and optional `description`, `tags`, and `expires_at`. Supported initial types are `generic`, `database`, `api_key`, `password`, `certificate`, and `json`. Values are limited to 1 MiB. JSON type values must parse as JSON. Secret names and tags are validated and scoped to an environment.

## Storage and security invariants

- `000005_core_secrets.sql` adds projects, environments, secrets, and immutable encrypted secret versions with composite tenant foreign keys. `000006_secret_access_policies.sql` enables secret-scope bindings and enforces organization-unique environment and secret IDs for unambiguous policy inheritance.
- AES-256-GCM encrypts each value with a newly generated DEK. That DEK is wrapped by the active project key. Each version stores ciphertext, nonce, algorithm/format versions, key references, DEK identifier, and wrapped DEK; plaintext is never stored in PostgreSQL or Redis.
- AAD is built from persisted organization, project, environment, secret, and random version identifiers. Updates and rollback create new version IDs and fresh DEKs.
- Business mutations and their audit event commit in the same PostgreSQL transaction. Metadata reads and denied decisions are audited. Lists never include ciphertext or plaintext.
- A value response is produced only through the ADR-0006 audit gate. Authorization precedes decryption, and no plaintext is returned if the durable success event fails to commit. Expired, deleted, suspended, or cross-tenant resources fail closed.
- Project, environment, and secret deletion is soft deletion. Encrypted versions remain retained and unavailable through the API. Automatic retention enforcement, purge, and recovery workflows are not implemented here; no automatic destruction of historical ciphertext is claimed.
- These routes do not yet implement request idempotency keys, distributed rate limiting, machine identities, or binary/streaming secret transport. Application request logs do not include bodies.

## Phase boundaries

The core Phase 3 requirements are organization/project/environment resources, secret CRUD and metadata, immutable version history, explicit retrieval, rollback-as-new-version, and scoped access policies. Phase 4's OpenAPI, CLI, SDK, personal token lifecycle, and developer-facing documentation are described in the [developer guide](../api/developer-guide.md) and [ADR-0009](../decisions/0009-personal-api-tokens.md). The unified dashboard is Phase 5. Phase 6 includes project-key rotation under [ADR-0010](../decisions/0010-project-key-rotation-jobs.md), root/organization rotation under [ADR-0012](../decisions/0012-hierarchical-key-rotation.md), and the first PostgreSQL dynamic credential provider/lease workflow under [ADR-0011](../decisions/0011-postgresql-dynamic-credential-leases.md). Per-secret schedules create durable, audit-linked requests for a user/provider to publish a replacement version; they do not rotate an external credential automatically. The developer reported automated checks passing on 2026-12-04; manual rotation, provider recovery and worker-restart exercises remain open. DEK-compromise re-encryption, retention/purge operations, and disaster-recovery workflows remain open.

## Code organization

The implementation stays in the single `internal/anubis/secrets` Go package so its application service and HTTP adapter share typed contracts without adding package cycles. Resource operations are separated by responsibility: `organizations.go` owns tenant membership and scoped policy use cases; `projects.go` owns project/environment lifecycle; `secrets.go` owns secret and version workflows; `storage.go` owns SQL, envelope, key, authorization, and audit helpers; `service.go` defines service dependencies and shared request/response types. HTTP routes and handlers are grouped in `http.go` and the `http_*.go` files by resource. Keep future business rules in these use-case files and keep transport-specific behavior in the HTTP adapter.
