# Rivergate API, Go SDK and CLI

Phase 4 provides the versioned REST API contract, a bearer-token flow for developer tools, the `rivergate-sdk-go` Go module, and the `rivergate` command line client.

## Contract and API behavior

The canonical OpenAPI 3.1 document is [`api/openapi.yaml`](../../api/openapi.yaml) and is served by the API at `GET /openapi.yaml`. All resource operations are versioned under `/api/v1`. Requests and responses use JSON. Errors use the form `{"error":{"code":"...","message":"...","request_id":"..."}}`; messages are safe for callers and request IDs can be used to correlate server logs.

Lists return an `items` array. Secret lists use `cursor` and `limit` (maximum 100); secret version history uses `before` and `limit`. Secret metadata and version listings never include values. Read a secret value only with the explicit `/value` or `/versions/{version}` route. Responses containing secret values use `Cache-Control: no-store`. Rivergate commits the read audit event before it returns a value; if the durable audit transaction fails, the read fails closed.

Use HTTPS for deployed instances. The Go SDK rejects plain HTTP except on loopback addresses. Do not place secret values in URLs, command arguments, request headers, source control, telemetry, or logs. Send values in JSON request bodies or through standard input/body files with appropriate local permissions.

## Browser sign-in and API tokens

The human sign-in flow begins with `make bootstrap-admin`, which writes a generated initial password to an exclusive owner-only file and stores only an Argon2id verifier. The first login is restricted to password change. The local administrator then configures Keycloak through `PUT /auth/oidc/provider`; Rivergate encrypts the client secret using a DEK wrapped by the configured root key. Normal users sign in through OIDC. Rivergate maps exact `(issuer, subject)` identities to Rivergate organizations and roles; email never links identities. After an OIDC identity receives system-admin access, local password login is disabled except during explicit `recovery-admin` CLI recovery. Recovery defaults to 15 minutes and is capped at one hour. Browser mutations require the `rivergate_csrf` cookie value in the `X-CSRF-Token` header. The [local Keycloak guide](../operations/local-oidc.md) describes the disposable smoke. Manual verification and independent security review are still pending.

System administrators can list identities, explicitly grant the system-admin role to an OIDC principal, and set an OIDC identity to `disabled` or `active`. Disabling an identity revokes its Rivergate sessions and API tokens in the same transaction as the audited status change. Rivergate refuses to disable the last active OIDC system administrator. Identity provider account changes do not flow back to Rivergate automatically; use the status API when immediate Rivergate revocation is required.

CLI and SDK calls use personal API tokens. A token belongs to its Rivergate principal, inherits that identity's current organization memberships and policies, and has no permissions of its own. It cannot grant access that the user lacks. Tokens are random, shown once, stored in PostgreSQL only as SHA-256 verifiers, audited on issue/revoke, immediately revocable, and expire within 90 days. Token creation and revocation are available only to the owning browser session and require CSRF validation. `GET /auth/tokens` returns metadata only. Local bootstrap credentials cannot be used during the initial forced password change; recovery tokens stop working when recovery expires, and manual deactivation revokes them.

The current dashboard does not yet have a token management screen. After OIDC redirects to the dashboard, open `http://127.0.0.1:8080/health/live` in a new tab and use its developer console to issue a token without printing the token into console history. This API-origin workflow works even when the dashboard is served separately:

```js
const csrfCookie = document.cookie.split("; ").find((part) => part.startsWith("rivergate_csrf="));
if (!csrfCookie) throw new Error("Rivergate CSRF cookie is missing");
const csrf = decodeURIComponent(csrfCookie.slice("rivergate_csrf=".length));
const response = await fetch("/auth/tokens", {
  method: "POST",
  credentials: "same-origin",
  headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
  body: JSON.stringify({ name: "rivergate-cli", expires_in_days: 30 }),
});
const result = await response.json();
if (!response.ok) throw new Error(result.error?.code ?? "token creation failed");
await navigator.clipboard.writeText(result.token);
console.log(result.item);
```

The raw value is now in the clipboard. Paste it directly into `rivergate auth login` through standard input. To revoke it, use its `item.id` with `DELETE /auth/tokens/{token}` from the same signed-in browser context and include the CSRF header:

```js
await fetch(`/auth/tokens/${result.item.id}`, {
  method: "DELETE",
  credentials: "same-origin",
  headers: { "X-CSRF-Token": csrf },
});
```

`rivergate auth logout` only removes the local CLI copy; it does not revoke the server token.

These are user tokens, not workload identities. Production applications should use platform-issued runtime identity and distinct machine principals, as described in [ADR-0014](../decisions/0014-workload-identity-and-delivery.md). Keep personal token expiry short and grant the user only the policies needed for that client.

## Go SDK

The SDK is the standalone `github.com/rivergate-dev/rivergate-sdk-go` Go module:

```go
import (
	"context"
	rivergate "github.com/rivergate-dev/rivergate-sdk-go"
)

client, err := rivergate.NewClient("https://rivergate.example.com", token)
if err != nil {
	return err
}

organizations, err := client.ListOrganizations(ctx)
if err != nil {
	return err
}
_ = organizations

value, err := client.GetSecretValue(ctx, orgID, projectID, environmentID, secretID, 0)
if err != nil {
	return err
}
_ = value // Do not log or persist this value.
```

The public `Client.Do` method supports every documented route. Typed helpers cover organization/project/environment lists, secret listing, secret creation and update, version history, rollback, explicit value retrieval, and project KMS operations. `APIError` exposes HTTP status, stable code, safe message and request ID. The SDK holds the token in memory only; callers choose their own credential storage. Values returned by `GetSecretValue`, `DecryptKMS`, `GenerateKMSDataKey`, and `DecryptKMSDataKey` are plaintext in process memory. Go strings cannot be reliably erased; clear byte slices when practical, and never log or persist plaintext keys or decrypted values.

### Project KMS keys

Create and list named keys under a project with `POST` and `GET /api/v1/organizations/{organization}/projects/{project}/kms/keys`. Key management requires the `key.manage` permission. A key is generated in Rivergate and wrapped by the project's active key before storage. PostgreSQL holds key metadata and wrapped key versions only. `POST .../keys/{key}/rotate` creates a new active version and retains prior versions for decrypting older envelopes. `PUT .../keys/{key}` accepts `{"status":"disabled"}` or `{"status":"enabled"}`. A disabled key cannot encrypt or decrypt. `DELETE .../keys/{key}` requires prior disablement and irreversibly clears all wrapped versions while retaining tombstone metadata.

Encrypt and decrypt use AES-256-GCM. `POST .../keys/{key}/encrypt` accepts plaintext as a base64-encoded JSON byte field and an optional authenticated `context`; the returned envelope includes the format, algorithm, key version, nonce and ciphertext. Decrypt requires the complete envelope and returns plaintext as base64 bytes. The context must match exactly because it is authenticated as additional data. A `key_user` policy binding at the project scope grants `key.use` for encryption, decryption and data-key operations; it does not grant secret reads or key management. Successful decrypt and unwrap responses are withheld unless the corresponding audit event commits.

`POST .../keys/{key}/data-keys` returns a fresh 256-bit plaintext DEK once and a wrapped copy. Store only the wrapped copy with your ciphertext; clear the plaintext key after use. `POST .../keys/{key}/data-keys/decrypt` unwraps a previously generated DEK using its key version and identifier. Rotated key versions remain usable while the key is enabled. The ANUBIS root wrapping key can use Rivergate's local keyring or an operator-configured AWS KMS, Google Cloud KMS or Azure Key Vault key. See the [external root KMS operations guide](../operations/external-root-kms.md) for supported workload credentials and rotation steps. These root providers wrap Rivergate hierarchy keys; project KMS API keys remain stored as wrapped key material in Rivergate.

### Dynamic credentials

The dynamic credential API supports PostgreSQL login roles and Redis ACL users. Provider credentials are encrypted at rest under an organization KEK. Use an exact `DYNAMIC_CREDENTIAL_ALLOWED_TARGETS` host/port allowlist on both API and worker. PostgreSQL and Redis provider setup, restrictions and expiry behavior are documented in the [PostgreSQL guide](../operations/postgres-dynamic-credential-provider.md) and [Redis guide](../operations/redis-dynamic-credential-provider.md). Redis ACL expiry requires the worker to delete expired users; monitor that worker and keep Redis leases short.

## CLI

Build the Go CLI from its sibling repository with `make -C ../rivergate-cli build`; the binary is `../rivergate-cli/bin/rivergate`. Token input must be piped so the CLI does not echo it:

```sh
pbpaste | ../rivergate-cli/bin/rivergate auth login --url http://127.0.0.1:8080
../rivergate-cli/bin/rivergate auth status
../rivergate-cli/bin/rivergate org list
../rivergate-cli/bin/rivergate project list ORG_ID
../rivergate-cli/bin/rivergate environment list ORG_ID PROJECT_ID
../rivergate-cli/bin/rivergate secret list ORG_ID PROJECT_ID ENVIRONMENT_ID
../rivergate-cli/bin/rivergate secret get ORG_ID PROJECT_ID ENVIRONMENT_ID SECRET_ID
../rivergate-cli/bin/rivergate auth logout
```

On Linux, pipe from the local clipboard utility you use, or provide `RIVERGATE_TOKEN` through a protected process environment. The CLI saves a token in the OS user config directory under `rivergate/config.json`, with owner-only directory and file permissions on supported filesystems. The file contains a bearer credential in plaintext; protect local backups and do not sync it to shared storage. `RIVERGATE_URL` and `RIVERGATE_TOKEN` override saved values.

Use standard input for mutating request bodies to keep secret values out of shell arguments (maximum request body 6 MiB). Body files contain plaintext; create them with owner-only permissions and remove them after use.

```sh
cat secret-request.json | ../rivergate-cli/bin/rivergate request --body-file - POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/environments/ENV_ID/secrets
```

The CLI includes convenience commands for authentication status, organization/project/environment listing, secret listing and retrieval, and project KMS key management and crypto operations. `rivergate kms encrypt` reads plaintext from stdin; `rivergate kms decrypt` reads an envelope from stdin and writes plaintext bytes to stdout. `rivergate kms data-key` prints a one-time plaintext DEK alongside its wrapped form, so protect its output. The generic `request` command accepts GET, POST, PUT and DELETE for other public API routes and prints JSON responses to stdout. Treat secret values, plaintext KMS results and generated keys as sensitive.

## Authentication and access errors

- `401 unauthenticated`: the session or token is missing, expired, revoked, or invalid.
- `403 forbidden`: the caller authenticated but the requested operation is outside their effective policies; browser CSRF failures use `csrf_failed`.
- `404 not_found`: the resource is missing or unavailable to the caller.
- `503 service_unavailable`: a dependency or durable operation is unavailable. A secret value is not returned when the read audit cannot commit.

All API tokens use the same underlying identity and authorization checks as browser sessions. Removing an organization membership or policy takes effect for the token on its next request.

## Kubernetes workload identity (Phase 7)

The initial operator trust mode uses a projected Kubernetes ServiceAccount JWT with the configured Rivergate audience. A Rivergate system administrator configures each cluster explicitly through `PUT /auth/workload/clusters/{cluster}` with its exact issuer, HTTPS JWKS URL and audience. Rivergate verifies the JWT signature, issuer, audience and time claims directly; it does not call Kubernetes TokenReview.

Create a mapping with `POST /auth/workload/clusters/{cluster}/mappings` using the exact namespace, ServiceAccount name and ServiceAccount UID. The response includes a machine `principal_id`. Add it to an organization with membership role `machine`; this membership grants no permission by itself. Then grant a narrow `secret_reader` policy at the required secret scope. Do not give machine identities broad organization roles. Machine identities cannot become system administrators, and workload bearer tokens can only read metadata or values allowed by their scoped Rivergate policies.

For example, after mapping the ServiceAccount, an organization administrator grants membership:

```json
{"principal_id":"MACHINE_PRINCIPAL_ID","role":"machine"}
```

Then create a policy at the exact secret scope:

```json
{"principal_id":"MACHINE_PRINCIPAL_ID","scope_type":"secret","scope_id":"SECRET_ID","role":"secret_reader"}
```

The organization membership endpoint is `POST /api/v1/organizations/{organization}/members`; the scoped policy endpoint is `POST /api/v1/organizations/{organization}/policies`. Machine principals cannot receive organization-wide policy bindings.

The operator exchanges its projected JWT at `POST /auth/workload/token-exchange`. Rivergate returns an opaque bearer token valid for five minutes only after the exchange audit commits. The token is kept in operator memory, stored at Rivergate only as a verifier and lifecycle metadata, and revoked when its cluster trust or ServiceAccount mapping is disabled or changed. Never put either token in CRDs, Kubernetes Secret targets, status, events or logs. The value delivered to a Kubernetes Secret is visible to authorized cluster and node principals; enable Kubernetes encryption at rest and restrict namespace RBAC.
