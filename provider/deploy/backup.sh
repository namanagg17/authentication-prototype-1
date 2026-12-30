#!/bin/sh
# Saves a compressed dump to S3 (BACKUP_BUCKET) or to a local folder (BACKUP_DIR).
set -eu
cd "$(dirname "$0")"
umask 077
name="oidc-$(date -u +%Y%m%dT%H%M%SZ).dump"
file="$(mktemp)"
trap 'rm -f "$file"' EXIT
docker compose exec -T db pg_dump --username postgres --format custom oidc > "$file"
# A dump that can't be listed is not a backup.
docker compose exec -T db pg_restore --list < "$file" > /dev/null
if [ -n "${BACKUP_DIR:-}" ]; then
  cp "$file" "$BACKUP_DIR/$name"
else
  aws s3 cp --only-show-errors "$file" "s3://${BACKUP_BUCKET:?}/$name"
fi
echo "Saved $name"
