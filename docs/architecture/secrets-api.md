# Phase 3 core secrets API

**Status:** Initial implementation in progress. This contract covers the first server slice; it is not yet an OpenAPI specification or a production-readiness claim.

All routes use `/api/v1`, require an active OIDC browser session, and return `Cache-Control: no-store`. Mutations require the session CSRF cookie and matching `X-CSRF-Token` header. Values are accepted only in JSON request bodies and never appear in metadata/list responses, audit records, error messages, or logs.

## Resource routes

| Method and path | Permission | Behavior |
|---|---|---|
| `GET /organizations` | active membership | List active organizations for the caller. |
| `POST /organizations` | system identity administration | Create an organization, assign the caller as initial owner, and initialize its organization KEK. |
| `GET /organizations/{org}/members` | organization management | List organization membership and identity display metadata. |
| `POST /organizations/{org}/members` | organization management | Grant/update a member role for an existing OIDC identity (`principal_id`, `role`). |
| `GET /organizations/{org}/projects` | metadata read | List active projects without values. |
| `POST /organizations/{org}/projects` | organization management | Create a project and its project encryption key. |
| `GET /organizations/{org}/projects/{project}/environments` | metadata read | List active environments. |
| `POST /organizations/{org}/projects/{project}/environments` | organization management | Create an environment. |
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

- `000005_core_secrets.sql` adds projects, environments, secrets, and immutable encrypted secret versions with composite tenant foreign keys.
- AES-256-GCM encrypts each value with a newly generated DEK. That DEK is wrapped by the active project key. Each version stores ciphertext, nonce, algorithm/format versions, key references, DEK identifier, and wrapped DEK; plaintext is never stored in PostgreSQL or Redis.
- AAD is built from persisted organization, project, environment, secret, and random version identifiers. Updates and rollback create new version IDs and fresh DEKs.
- Every metadata read, mutation, and denied decision is audited. Data mutations and their audit event commit in the same PostgreSQL transaction.
- A value response is produced only through the ADR-0006 audit gate. Authorization precedes decryption, and no plaintext is returned if the durable success event fails to commit. Expired, deleted, suspended, or cross-tenant resources fail closed.
- Lists never include ciphertext or plaintext. Soft deletion retains historical ciphertext; purge/retention workflows are not implemented in this slice.

## Remaining Phase 3 work

This slice does not yet provide project/environment update or deletion, scoped policy-binding administration, OpenAPI generation, API idempotency keys, rate limiting, retention/purge jobs, value streaming/binary transport, or a dashboard workflow. Automated key rotation and recovery remain later lifecycle work as documented in [ADR-0005](../decisions/0005-tenant-isolation.md). Do not expose these internal routes as a stable public contract until the next implementation/review pass.
