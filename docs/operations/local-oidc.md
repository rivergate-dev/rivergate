# Local Keycloak provider for Rivergate development

**Status:** Local bootstrap and administrator-managed OIDC are implemented. This is the manual disposable smoke procedure; run it only against local disposable data and a test Keycloak realm.

The target setup is: create the Rivergate local bootstrap administrator, change the initial password, configure this Keycloak realm/client from the Rivergate administration flow, then sign in through Keycloak. Keycloak owns human passwords, MFA and identity lifecycle. Rivergate maps exact `(issuer, subject)` identities to organizations and roles. See [ADR-0008](../decisions/0008-human-authentication.md).

## Prepare a disposable Keycloak instance

For local development, run Keycloak in its development mode with its published container image and bind the port to loopback only. Use a disposable administrator credential and do not reuse it outside this local instance. Keycloak's official guide covers [running the server in a container](https://www.keycloak.org/server/containers).

In the Keycloak Admin Console:

1. Create a realm named `rivergate`.
2. Create an OpenID Connect client, for example `rivergate-local`.
3. Enable client authentication and Standard flow. Leave direct access grants disabled.
4. Register the exact callback URL that Rivergate presents in its OIDC configuration page. The local API origin is `http://127.0.0.1:8080`; do not mix `localhost` and `127.0.0.1` between the browser, callback, and cookie host.
5. Configure PKCE with `S256` if Keycloak exposes that setting.
6. Create a disposable enabled test user. Do not use a valuable or reused password.

Keep the issuer URL, client ID and client secret available for submission to Rivergate's authenticated configuration endpoint. Do not commit or paste the client secret into chat, logs or source control. Rivergate encrypts it at rest through the configured key provider and never returns the saved value.

## Rivergate testing status

Run `make -C ../rivergate-deployment up` and then `make bootstrap-admin`. Read the generated credentials from `../rivergate-deployment/.dev/secrets/bootstrap-admin-credentials` using a protected terminal. The password file is created once and the command refuses to overwrite it or an existing bootstrap identity. Use `/auth/local/login` with a cookie jar; verify `password_change_required` is true. Read the CSRF cookie from the jar and call `/auth/local/password`. The password change revokes the setup session; log in again using the changed password before continuing.

Configure the provider with an authenticated `PUT /auth/oidc/provider` request containing `issuer`, `client_id`, `client_secret` and the exact `redirect_url`; include the CSRF header. Use a private temporary request body file with mode 600 or a local prompt helper. The client secret must not appear in shell history, process arguments, output or logs. Verify `GET /auth/oidc/provider` returns provider metadata but no secret. Sign in at `/auth/oidc/login`, then use the signed-in administrator to list `/auth/identities` and grant system-admin access to the exact OIDC principal with `POST /auth/identities/{principal}/system-admin`. The handoff disables normal local login.

Test identity revocation by adding a second OIDC administrator, then send `PUT /auth/identities/{principal}/status` with `{"status":"disabled"}` and the CSRF header. Verify the target's active session and API token no longer authenticate. Rivergate prevents disabling the last active OIDC system administrator. Re-enabling the identity does not restore revoked sessions or tokens.

For recovery testing, after the OIDC handoff run `make recovery-activate` on the trusted operator host (15-minute default; one-hour maximum). For a shorter expiry test, export the same local database variables used by the Make target and run `go run ./cmd/recovery-admin activate --duration 1m`. Confirm activation and recovery login in the audit trail. Wait one minute and verify local login fails automatically, then run `make recovery-deactivate` to record closure and revoke sessions and tokens. A new activation is blocked until the previous activation is closed. The `--operator` audit label is self-reported; protect operator-host and database access. The CLI does not provide a separate operator identity provider.

The manual smoke test should verify:

- first-run local administrator creation and one-time initial password delivery;
- mandatory password change and rejection of administrative actions before that change;
- authenticated, CSRF-protected Keycloak configuration, including secret encryption at rest;
- successful Keycloak login with state, nonce, issuer, audience, signature and callback validation;
- no privileges for an authenticated but unmapped identity;
- explicit audited grants mapping the exact `(issuer, subject)` to Rivergate system/org roles;
- no identity linking or role grant based only on email;
- after verified OIDC-admin handoff, normal local password login is disabled; explicit out-of-band recovery activation expires automatically and is audited. Its system-admin role does not grant tenant secret access.
