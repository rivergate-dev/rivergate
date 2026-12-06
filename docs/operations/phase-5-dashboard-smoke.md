# Phase 5 dashboard smoke

**Status:** Dashboard implementation is present. Run these checks and record the manual results before marking Phase 5 verified. Use a disposable local Rivergate database and non-production identities for write, delete, secret-reveal, and access-control checks.

## Automated checks

Run from the repository root:

```sh
make test
make test-integration
make lint
make build
make -C ../rivergate-deployment config
```

These checks do not replace the browser workflows below. Phase 2 still requires its independent security review and disposable bootstrap/OIDC sign-off.

## Start the dashboard

```sh
make -C ../rivergate-deployment up
```

Open `http://127.0.0.1:5173`. The dashboard calls the local API through the Vite proxy. For OIDC, keep the browser hostname, configured callback hostname, and `VITE_API_ORIGIN` consistent; the default local API origin is `http://127.0.0.1:8080`.

If this is a fresh disposable database, create the initial administrator with `make bootstrap-admin` and read the one-time credentials from `../rivergate-deployment/.dev/secrets/bootstrap-admin-credentials` using a protected terminal. Existing bootstrap identities should be reused; do not reset or replace credentials to repeat this smoke.

## Browser workflow checklist

1. Sign in with the local bootstrap account. Confirm the first login requires a password change. The change revokes the setup session, so sign in again with the new password and confirm the dashboard opens.
2. Confirm the overview reports live readiness and organization data. As a system administrator, open OSIRIS and confirm its process-lifetime request values and component health come from live measurements; a fresh process may show zero requests.
3. As a system administrator, create an organization. Rename it and confirm the selected organization and listing update.
4. Under ANUBIS, create a project and an environment. Rename each. In the disposable tenant, soft-delete a project and environment and confirm their descendants are no longer reachable through active-resource API routes.
5. Create a disposable secret with metadata and a test value. Confirm list/detail/version pages show metadata only. Use **Reveal current value** to request it explicitly, then hide it and confirm it clears after 30 seconds or when switching secrets.
6. Update the secret with a different test value. Confirm the current version increments, the editor never pre-fills secret bytes, and the earlier version can be explicitly revealed and rolled back as a new version.
7. Set an expiry in the future and confirm it appears in the secret metadata. Use the UI's delete action and confirm the secret is soft-deleted.
8. Under Access control, grant a membership and a scoped policy to a disposable identity. Confirm the bindings appear, then revoke them and confirm the view refreshes.
9. Under Keys and audit, confirm only key metadata is shown and audit records contain event metadata without secret values or wrapped key bytes. Load an older audit page and confirm pagination continues.
10. Sign out. Confirm protected pages return to the sign-in screen.

## OIDC and platform administration

OIDC requires a disposable Keycloak realm and the bootstrap-to-OIDC procedure in [Local Keycloak provider](local-oidc.md). In the dashboard, configure the provider using its exact callback URL, sign in with a disposable Keycloak identity, grant a verified system-admin identity, and verify OIDC sign-out/sign-in. The saved client secret must never be displayed again. Test disabling and re-enabling only a second disposable identity; do not disable the last active OIDC system administrator.

Recovery stays out of the dashboard. Exercise its 15-minute default/one-hour maximum only with the `recovery-admin` CLI and disposable data as documented in [Local Keycloak provider](local-oidc.md).

## Phase 5 completion record

Record the commands run, browser scenarios completed, any failures, and the commit reviewed. Mark Phase 5 verified only after the automated checks pass and the applicable dashboard workflows have been reviewed. Do not record Phase 2 as signed off until its separate independent review and bootstrap/OIDC smoke gates are satisfied.
