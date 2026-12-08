# Redis dynamic credential provider

The Redis adapter creates one Redis ACL user per lease. Each user receives a generated password, access to keys under one configured prefix, and only the configured command allowlist. Provider credentials are organization-KEK-wrapped and encrypted at rest. Rivergate stores only provider metadata and encrypted configuration in PostgreSQL.

## Target requirements

- Redis 6.2 or later with ACL user management and `CLIENT KILL USER` enabled. Use an administrative ACL identity that can create and delete users and terminate sessions.
- Configure TLS for production targets. The adapter sets TLS 1.2 or newer and verifies the target hostname.
- Set `DYNAMIC_CREDENTIAL_ALLOWED_TARGETS` on API and worker to exact `host:port` values. Network egress controls should also restrict both processes to these destinations.
- Use an administrative ACL identity dedicated to Rivergate. Its password is encrypted before it is stored. Do not grant unrelated application access through this identity.
- Choose a key prefix reserved for the application, such as `orders:tenant-a:`. Issued users can access only keys matching that prefix.

Register through `POST /api/v1/organizations/{organization}/projects/{project}/dynamic-credential-providers`:

```json
{
  "provider_type": "redis",
  "address": "redis.internal.example:6379",
  "username": "rivergate-admin",
  "password": "ADMIN_ACL_PASSWORD",
  "database": 0,
  "tls": true,
  "key_prefix": "orders:tenant-a:",
  "commands": ["get", "set", "del", "exists"]
}
```

The `commands` field is optional and defaults to `get` and `set`. Supported commands are `get`, `set`, `del`, `exists`, `expire`, `ttl`, `incr`, `decr`, `hget`, `hset`, `hdel`, `lrange`, `lpush`, `rpush`, `sadd`, `srem`, `smembers`, `zadd`, `zrange`, `zrem`, `mget`, and `mset`. Administrative, scripting, keyspace-wide, and server commands are not available to issued users.

## Lease behavior and expiry

The API returns the ACL username and one-time password after the lease is committed and its audit event is durable. Rivergate never stores the generated password. Renewal replaces the ACL password and terminates existing sessions for that user. Explicit revocation terminates sessions and deletes the Redis ACL user.

Redis ACL users do not have native per-user expiration. The expiry worker terminates user sessions and deletes the ACL user when it processes an expired lease, so target-side expiry is asynchronous and depends on a healthy Rivergate worker and network access to Redis. Monitor worker readiness and dynamic-credential expiry failures; keep Redis leases short and use an application-side deadline. A lost worker delays revocation until it recovers. Test behavior through any Redis proxy or managed-service endpoint in use.

## Verification

Use a disposable Redis target to verify the issued user can run only the configured commands and can access only the reserved prefix. Confirm renewal invalidates the old password, explicit revocation prevents new logins, and expiry is processed by the worker. Test worker restart and Redis outage recovery. Review Redis server, proxy, Rivergate, and audit logs to confirm no provider or issued passwords are recorded. Do not run these checks with production credentials.
