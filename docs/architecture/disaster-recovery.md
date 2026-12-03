# Disaster recovery architecture

**Status:** Phase 0 proposal. Customer-specific RPO/RTO targets are unresolved operational inputs and must be set before production deployment.

## Recoverable state

PostgreSQL contains durable tenant metadata, encrypted secret versions, wrapped DEKs, key references, policy, job/outbox state, audit records and recovery catalog. Redis contains reconstructible cache and queue delivery state; it is not a required backup source for durable jobs. KEKs are outside PostgreSQL and must have an independent provider recovery path. Kubernetes CRDs and target Secrets are restored through Kubernetes backup and/or reconciliation; Rivergate cannot recover values from a cluster after source data and keys are lost.

## Backup design

- PostgreSQL: encrypted base backups plus continuous WAL/PITR where required; capture schema/migration version and consistency metadata. Protect backup encryption keys independently.
- Key provider: enable provider-native key redundancy/version retention and recovery controls; export/protect software-managed key material only through approved recovery ceremony. A DB backup without decrypt-capable keys is not recoverable.
- Configuration: backup non-secret config, deployment/chart version, identity-provider metadata and key references separately from secret material. Protect credentials through the external secret system.
- Redis: persistence can speed restart but is not the only job recovery mechanism. Rebuild streams from PostgreSQL outbox/reconciliation.
- Kubernetes: back up CRDs and deployment config; Kubernetes Secret backup is sensitive plaintext and must be encrypted and separately access-controlled.

## Restore sequence

1. Declare incident, freeze destructive key cleanup/retention jobs, preserve forensic logs and identify recovery point.
2. Restore PostgreSQL into an isolated environment and verify database integrity/schema/migration level.
3. Re-establish key-provider access and validate that required KEK versions can unwrap sample DEKs. Do not expose traffic until keys are confirmed.
4. Restore/rotate configuration and identity-provider connectivity; create fresh runtime credentials.
5. Rebuild Redis operational structures from durable outbox/job rows and expire stale leases.
6. Start workers in safe paused/reconciliation mode, inspect pending/uncertain external side effects, then resume idempotent work.
7. Validate secret decryption and AAD for a sampled set across tenants/versions, audit chain/checkpoints, policy decisions and API readiness.
8. Restore dashboard/operator connectivity and verify a non-production workload sync before resuming broad traffic.
9. Record actual recovery point/time, data gaps, unresolved jobs, integrity checks and customer notifications.

## Key loss and compromise

If a required KEK is permanently lost and no valid recovery copy exists, ciphertext may be unrecoverable. This is not solvable by restoring PostgreSQL. Customer-managed key deletion policies and recovery responsibilities must be explicit. On suspected compromise, restrict/revoke provider access, preserve audit evidence, rotate affected application credentials, rewrap or re-encrypt where warranted, and verify backups. Emergency revocation can conflict with historical decryptability; the authorized incident procedure must define the priority.

## Verification and targets

Production deployments define and publish RPO, RTO, backup retention, geographic scope, failover ownership, key recovery custodians, and customer/operator responsibilities. Perform scheduled restore exercises into an isolated account/cluster and test both data recovery and key recovery. A backup job marked successful is not sufficient evidence. Store exercise metadata and sanitized result in PostgreSQL and export evidence outside the same failure domain.
