#!/bin/bash
# Runs on the server: deploy.sh IMAGE. AWS Systems Manager calls it (see infra/aws.yml).
# If the new version doesn't become healthy, the previous one is started again.
set -euo pipefail
image="${1:?Usage: deploy.sh IMAGE}"
root=/opt/oidc
new="$root/releases/${image##*:}"
# Same path for every release. Otherwise Docker would also replace Caddy and the database each time.
shared="$root/shared"
# DOMAIN, AWS_REGION, EMAIL_FROM, SMTP_HOST, CONTACT_EMAIL and BACKUP_BUCKET, written by infra/aws.yml
set -a
# shellcheck source=/dev/null
. "$root/config.env"
set +a
umask 077

exec 9> "$root/deploy.lock"
flock 9

aws ecr get-login-password | docker login --username AWS --password-stdin "${image%%/*}"
docker pull --quiet "$image"

# The deploy files come from the image itself, so both are always the same version.
rm -rf "$new"
mkdir -p "$new"
container="$(docker create "$image")"
docker cp "$container:/app/deploy/." "$new"
docker rm "$container" > /dev/null
chmod 755 "$new" "$new"/*.sh
chmod 644 "$new"/{compose.yml,Caddyfile}

secret() { aws ssm get-parameter --with-decryption --name "/oidc/$1" --query Parameter.Value --output text; }
db_admin="$(secret db-admin-password)"
db_app="$(secret db-app-password)"
demo_a="$(secret demo-a-secret)"
demo_b="$(secret demo-b-secret)"
smtp_password="$(secret smtp-password)"
cat "$root/config.env" - > "$new/.env" <<ENV
IMAGE=$image
DB_ADMIN_PASSWORD=$db_admin
DB_APP_PASSWORD=$db_app
DEMO_A_SECRET=$demo_a
DEMO_B_SECRET=$demo_b
SMTP_PASSWORD=$smtp_password
SHARED_DIR=$shared
ENV

start() {
  mkdir -p "$shared" &&
    cp "$1/Caddyfile" "$1/init-db.sh" "$shared/" &&
    chmod 644 "$shared/Caddyfile" && chmod 755 "$shared/init-db.sh" &&
    cd "$1" &&
    docker compose up --detach --wait --remove-orphans caddy app demo-a demo-b &&
    docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile
}

previous="$(readlink "$root/current" || true)"
if [ -n "$previous" ]; then "$previous/backup.sh"; fi

if (start "$new"); then
  ln -sfn "$new" "$root/current"
  docker image prune --all --force --filter 'until=168h' > /dev/null
  echo "Deployed $image"
  exit 0
fi

(cd "$new" && docker compose logs --tail 50 app migrate) || true
if [ -n "$previous" ]; then
  echo "Not healthy. Starting the previous version again."
  # Works because migrations must stay compatible with the version before them.
  (start "$previous")
fi
exit 1
