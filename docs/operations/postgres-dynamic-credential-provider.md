# PostgreSQL dynamic credential provider

Rivergate's first dynamic credential adapter creates short-lived PostgreSQL login roles that inherit one configured, non-login application role. The lease default is one hour and the maximum is 24 hours. Rivergate returns the generated password once; it does not store it. Provider DSNs are encrypted with a random data key wrapped by the organization's KEK.

This is a provider integration guide, not a customer-facing KMS design. It grants only access to the selected PostgreSQL target and base role.

## Target preparation

Use a dedicated PostgreSQL target for the provider. Create a `NOLOGIN` base role containing only the application permissions leased identities need. Do not grant it administrative privileges, and do not reuse a broad application owner role.

Install the security-definer functions as a target DBA, passing the chosen role and database to `psql`:

```sh
psql "host=TARGET_HOST dbname=TARGET_DATABASE user=TARGET_DBA sslmode=verify-full" \
  --set=base_role=APP_LEASE_BASE_ROLE \
  --set=target_database=TARGET_DATABASE \
  --file=docs/operations/postgres-dynamic-credential-provider.sql
```

The script prompts for the dedicated `rivergate_dynamic_client` password. Store it in a protected secret file for the Rivergate server. Configure `DYNAMIC_CREDENTIAL_ALLOWED_TARGETS` on both API and worker as a comma-separated list of exact `host:port` targets. Wildcards and URL patterns are rejected. The supplied DSN host and port must match one entry. Production requires `sslmode=verify-full`; TLS-free access is limited to development/test and requires an explicit target allowlist entry.

The target allowlist limits the destinations Rivergate can be asked to contact. Restrict API/worker egress to those PostgreSQL targets and use operator-controlled DNS; an allowlisted hostname is not a substitute for network egress controls.

Configure the target's password authentication to use SCRAM for the generated `rg_` accounts. Grant the base role `CONNECT` on the target database and only the application privileges required by leases. The provider refuses targets unless SCRAM password hashing is active and it verifies that PostgreSQL parameter logging is disabled (`log_parameter_max_length=0`, `log_parameter_max_length_on_error=0`), statement logging and duration sampling are disabled (`log_statement=none`, `log_min_duration_statement=-1`, `log_min_duration_sample=-1`), and pgaudit parameter/class logging is disabled. These checks cover PostgreSQL's reported settings; target operators must also review extensions, proxies, managed-database logs, `pg_hba.conf`, and external collection for query/bind capture or passwordless authentication before registering it. Do not register a target whose logging path may record provider call parameters or nested role-management statements.

## Runtime behavior

- Issuance and renewal use opaque generated role names and strong random passwords. Password material is never written to Rivergate's database, Redis, audit events, or application logs.
- Credentials are returned only after the corresponding success audit event and lease state commit in PostgreSQL. If audit persistence fails, Rivergate returns no credential and attempts to revoke the target role.
- The target role's `VALID UNTIL` prevents new password logins after expiry. Existing sessions are terminated by the Rivergate lease worker when it processes expiry. Operators must keep that worker running and monitor its health.
- Revocation disables login, removes the configured base-role membership, clears the password, and terminates current sessions. Failures remain retryable with exponential backoff and durable audit events.
- The API requires an `Idempotency-Key` for issue, renew, and revoke. Reusing a key cannot produce a second credential. Renewal replaces the password and terminates existing sessions for the generated role. Rivergate never persists the response password, so if a client loses a successful issue or renewal response, the password cannot be retrieved; issue a new lease or renew with a new idempotency key after checking lease status.
- Lease metadata and provider metadata are durable in PostgreSQL. Redis is not the source of truth for lease expiry or revocation.

## Local development smoke flow

1. Apply Rivergate migrations and start API, worker, PostgreSQL, and Redis using the repository's normal development setup.
2. Prepare a separate disposable PostgreSQL target and install the provider SQL above. Do not install the dynamic-role functions in Rivergate's own application database. Add the target's exact `host:port` to `DYNAMIC_CREDENTIAL_ALLOWED_TARGETS` for both API and worker. In Compose, set this variable before `make -C ../rivergate-deployment up`. For local TLS-free development, Rivergate must run with `RIVERGATE_ENV=development` or `test`; the target must still be explicitly allowlisted.
3. Register the target with an owner-level session using `POST /api/v1/organizations/{organization}/projects/{project}/dynamic-credential-providers`; provide the provider DSN in the JSON `dsn` field. The response contains only provider metadata.
4. Issue a lease with `POST .../dynamic-credential-providers/{provider}/leases`, an `Idempotency-Key` of at least 16 allowed characters, and `{"duration_seconds":3600}`. Save the one-time password directly into your disposable local client process; do not paste it into tickets, logs, or shell history.
5. Connect to the target with the returned host, port, database, username, and password. Verify the account inherits only the selected base role.
6. Renew with a new idempotency key and verify the old password stops working while the new password works.
7. Revoke the lease and confirm new connections fail and existing sessions are terminated. Also test automatic expiry on a short disposable lease and confirm the worker marks the lease expired.
8. Verify Rivergate audit entries for provider registration, issuance, renewal, revocation, and expiry. Confirm there is no password or DSN in the database, Redis, Rivergate logs, or target logs.

Do not use production credentials for this smoke exercise.
