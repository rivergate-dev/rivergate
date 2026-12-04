# Rivergate API, Go SDK and CLI

Phase 4 provides the versioned REST API contract, a bearer-token flow for developer tools, the `sdk/go/rivergate` Go package, and the `rivergate` command line client.

## Contract and API behavior

The canonical OpenAPI 3.1 document is [`api/openapi.yaml`](../../api/openapi.yaml) and is served by the API at `GET /openapi.yaml`. All resource operations are versioned under `/api/v1`. Requests and responses use JSON. Errors use the form `{"error":{"code":"...","message":"...","request_id":"..."}}`; messages are safe for callers and request IDs can be used to correlate server logs.

Lists return an `items` array. Secret lists use `cursor` and `limit` (maximum 100); secret version history uses `before` and `limit`. Secret metadata and version listings never include values. Read a secret value only with the explicit `/value` or `/versions/{version}` route. Responses containing secret values use `Cache-Control: no-store`. Rivergate commits the read audit event before it returns a value; if the durable audit transaction fails, the read fails closed.

Use HTTPS for deployed instances. The Go SDK rejects plain HTTP except on loopback addresses. Do not place secret values in URLs, command arguments, request headers, source control, telemetry, or logs. Send values in JSON request bodies or through standard input/body files with appropriate local permissions.

## Browser sign-in and API tokens

Human sign-in uses the configured OIDC provider. Open `/auth/oidc/login` using the exact host configured in `OIDC_REDIRECT_URL`; local Compose uses `http://127.0.0.1:8080`, not `localhost`. The callback validates state, nonce, issuer, audience and the exact callback URL before establishing an HttpOnly browser session, then redirects to `DASHBOARD_URL` (local Compose: `http://127.0.0.1:5173`). Browser mutations require the `rivergate_csrf` cookie value in the `X-CSRF-Token` header. The local Vite server proxies `/auth` to the API.

CLI and SDK calls use personal API tokens. A token belongs to the signed-in OIDC identity, inherits that identity's current organization memberships and policies, and has no permissions of its own. It cannot grant access that the user lacks. Tokens are random, shown once, stored in PostgreSQL only as SHA-256 verifiers, audited on issue/revoke, immediately revocable, and expire within 90 days. Token creation and revocation are available only to the owning browser session and require CSRF validation. `GET /auth/tokens` returns metadata only.

The current dashboard does not yet have a token management screen. After OIDC redirects to the dashboard, open its developer console and issue a token without printing the token into console history:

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

These are user tokens, not independent machine identities. A future machine identity and token-scope model needs a separate security design. Until then, keep token expiry short and grant the user only the policies needed for that client.

## Go SDK

The module is part of the Rivergate Go module and adds no new dependency:

```go
import (
	"context"
	rivergate "github.com/rivergate-dev/rivergate/sdk/go/rivergate"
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

The public `Client.Do` method supports every documented route. Typed helpers cover organization/project/environment lists, secret listing, secret creation and update, version history, rollback, and explicit value retrieval. `APIError` exposes HTTP status, stable code, safe message and request ID. The SDK holds the token in memory only; callers choose their own credential storage. Values returned by `GetSecretValue` are plaintext in process memory; Go strings cannot be reliably erased. Do not log or persist them, and clear byte slices derived by callers when practical.

## CLI

Build the Go CLI with `make build`; the binary is `bin/rivergate`. Token input must be piped so the CLI does not echo it:

```sh
pbpaste | ./bin/rivergate auth login --url http://127.0.0.1:8080
./bin/rivergate auth status
./bin/rivergate org list
./bin/rivergate project list ORG_ID
./bin/rivergate environment list ORG_ID PROJECT_ID
./bin/rivergate secret list ORG_ID PROJECT_ID ENVIRONMENT_ID
./bin/rivergate secret get ORG_ID PROJECT_ID ENVIRONMENT_ID SECRET_ID
./bin/rivergate auth logout
```

On Linux, pipe from the local clipboard utility you use, or provide `RIVERGATE_TOKEN` through a protected process environment. The CLI saves a token in the OS user config directory under `rivergate/config.json`, with owner-only directory and file permissions on supported filesystems. The file contains a bearer credential in plaintext; protect local backups and do not sync it to shared storage. `RIVERGATE_URL` and `RIVERGATE_TOKEN` override saved values.

Use standard input for mutating request bodies to keep secret values out of shell arguments (maximum request body 6 MiB). Body files contain plaintext; create them with owner-only permissions and remove them after use.

```sh
cat secret-request.json | ./bin/rivergate request --body-file - POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/environments/ENV_ID/secrets
```

The generic `request` command accepts GET, POST, PUT and DELETE, and prints JSON responses to stdout. Treat output from explicit secret value reads as sensitive.

## Authentication and access errors

- `401 unauthenticated`: the session or token is missing, expired, revoked, or invalid.
- `403 forbidden`: the caller authenticated but the requested operation is outside their effective policies; browser CSRF failures use `csrf_failed`.
- `404 not_found`: the resource is missing or unavailable to the caller.
- `503 service_unavailable`: a dependency or durable operation is unavailable. A secret value is not returned when the read audit cannot commit.

All API tokens use the same underlying identity and authorization checks as browser sessions. Removing an organization membership or policy takes effect for the token on its next request.
