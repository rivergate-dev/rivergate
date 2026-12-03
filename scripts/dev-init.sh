#!/bin/sh
set -eu

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
secret_dir="$root_dir/.dev/secrets"

if [ -e "$secret_dir" ] || [ -e "$root_dir/.env" ]; then
	printf '%s\n' "Development files already exist; refusing to overwrite credentials. Remove .dev/secrets and .env only if you intend to reinitialize local data." >&2
	exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
	printf '%s\n' "openssl is required to generate local development credentials." >&2
	exit 1
fi

umask 077
mkdir -p "$secret_dir"
chmod 700 "$root_dir/.dev" "$secret_dir"
db_password=$(openssl rand -hex 32)
redis_password=$(openssl rand -hex 32)
oidc_placeholder=$(openssl rand -hex 32)

printf '%s\n' "$db_password" > "$secret_dir/database_password"
printf '%s\n' "$redis_password" > "$secret_dir/redis_password"
printf '%s\n' "$oidc_placeholder" > "$secret_dir/oidc_client_secret"
printf 'user default on >%s ~* &* +@all\n' "$redis_password" > "$secret_dir/redis_acl"
chmod 444 "$secret_dir/database_password" "$secret_dir/redis_password" "$secret_dir/oidc_client_secret" "$secret_dir/redis_acl"

printf 'LOCAL_UID=%s\nLOCAL_GID=%s\nOIDC_ISSUER=\nOIDC_CLIENT_ID=\nOIDC_CLIENT_SECRET_FILE=\nOIDC_REDIRECT_URL=\n' "$(id -u)" "$(id -g)" > "$root_dir/.env"
chmod 600 "$root_dir/.env"
unset db_password redis_password oidc_placeholder
printf '%s\n' "Local development credentials created under .dev/secrets. Their values were not printed."
