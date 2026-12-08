# External root KMS providers

ANUBIS can use Rivergate's protected local root keyring or a provider managed by AWS KMS, Google Cloud KMS, or Azure Key Vault. The external key wraps only Rivergate child keys. Secret values, envelopes, PostgreSQL rows, and application data keys do not get sent to the provider.

Set the same root provider configuration for API, worker, and `root-key-rotate`. Keep the active key and every retained key reference consistent across all processes. Configure permissions for the exact encrypt/decrypt or wrap/unwrap operations required by the provider; Rivergate does not need key administration rights at runtime.

## Configuration

The common fields can be set in `config.example.json` or through environment variables:

```json
{
  "root_key_provider": "aws",
  "root_kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/KEY_UUID",
  "root_kms_key_version": 1,
  "root_kms_aws_region": "us-east-1",
  "root_kms_retained_keys": []
}
```

Environment equivalents are `ROOT_KEY_PROVIDER`, `ROOT_KMS_KEY_ID`, `ROOT_KMS_KEY_VERSION`, and `ROOT_KMS_AWS_REGION`. `ROOT_KMS_RETAINED_KEYS` is configured in the JSON file as an array of `{ "id": "...", "version": 1 }` objects. No provider credential belongs in Rivergate configuration.

### AWS KMS

Use `root_key_provider: "aws"`, a full KMS key ARN, its Rivergate reference version, and the key's AWS region. Runtime credentials are resolved from AWS access-key environment variables, web identity (`AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`), ECS task credentials, or EC2 instance metadata credentials. The IAM role needs `kms:Encrypt` and `kms:Decrypt` on this key; web identity roles also need the normal STS trust relationship. Prefer workload roles over long-lived access keys.

Rivergate binds the canonical child-key context into AWS KMS EncryptionContext. The active ARN is used for new wrapping, and configured retained ARN/version references are the only references accepted for unwrap.

### Google Cloud KMS

Use `root_key_provider: "gcp"`, `root_kms_key_id` set to a CryptoKey resource such as `projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY`, and a positive `root_kms_key_version` used as Rivergate's root reference version. Credentials are obtained from a service-account key file named by `GOOGLE_APPLICATION_CREDENTIALS`, or the Google Compute Engine metadata service. Grant the runtime principal `cloudkms.cryptoKeyVersions.useToEncrypt` and `cloudkms.cryptoKeyVersions.useToDecrypt` on the selected key. The key must be a symmetric encryption key that supports the Cloud KMS Encrypt/Decrypt API. Cloud KMS encrypts with the key's configured primary version and embeds the selected version in ciphertext; Rivergate's configured reference version is logical metadata, not a Cloud KMS version selector.

The adapter passes the canonical child-key context as additional authenticated data. Retain the exact old CryptoKey resource and Rivergate reference version in `root_kms_retained_keys` until root rewrap has completed. If the CryptoKey primary version changes but the resource stays the same, increment `root_kms_key_version` and run the root rewrap job so Rivergate records the new active reference.

### Azure Key Vault

Use `root_key_provider: "azure"`, with `root_kms_key_id` set to a fully versioned key URI such as `https://VAULT.vault.azure.net/keys/KEY/VERSION` and a positive `root_kms_key_version`. The adapter supports a service principal (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`), federated workload identity (`AZURE_FEDERATED_TOKEN_FILE` with client and tenant IDs), and managed identity through IMDS or the local App Service identity endpoint. Grant the identity the key wrap and unwrap operations only. Configure an RSA key that supports `RSA-OAEP-256`.

Azure's wrap API does not accept caller-provided authenticated data. Rivergate places a versioned digest of the canonical child-key context inside the RSA-wrapped payload and verifies it after unwrap. Use an RSA-2048 or larger key because the authenticated payload is larger than a 256-bit DEK. Keep the key URI version pinned; do not configure an unversioned key URI.

## Root key rotation

1. Provision the new external key version and grant API, worker, and rotation-tool identities access to both the new and old key versions.
2. Update the active key ID/version and add the prior key reference to `root_kms_retained_keys` on every Rivergate process.
3. Run `root-key-rotate --operator OPERATOR_ID` using that configuration. The command records a durable, audited root rewrap job; the worker processes it in bounded batches.
4. Keep the old provider key enabled and retained until the job is complete and a restore test has proved that backups can be recovered with the new configuration.
5. Remove the old reference from configuration only after no database records or retained backups depend on it. Disable or destroy the old provider key according to the provider's retention policy.

The API intentionally refuses startup when the configured active root reference differs from Rivergate's recorded root state. The rotation command is the supported path to activate a new reference. Cloud KMS outages or permission errors fail key operations closed; keep an independently tested recovery path and provider-side audit logging.
