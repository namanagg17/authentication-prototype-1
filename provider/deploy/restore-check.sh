#!/bin/sh
# Restores a dump into a new, empty database and prints what is in it.
# Never touches the live database. Usage: restore-check.sh FILE.dump
set -eu
dump="${1:?Usage: restore-check.sh FILE.dump}"
name="oidc-restore-check-$$"
trap 'docker rm --force --volumes "$name" > /dev/null' EXIT
docker run --detach --name "$name" --env POSTGRES_HOST_AUTH_METHOD=trust --network none postgres:18-alpine > /dev/null
# -h checks the final server, not the temporary one used during setup.
until docker exec "$name" pg_isready --quiet -h 127.0.0.1 -U postgres; do sleep 1; done
docker exec "$name" psql --quiet -U postgres -c 'CREATE ROLE oidc_app' -c 'CREATE DATABASE oidc OWNER oidc_app'
docker exec -i "$name" pg_restore --exit-on-error -U postgres --dbname oidc < "$dump"
docker exec "$name" psql -U postgres --dbname oidc --tuples-only --no-align --field-separator ': ' -c "
  SELECT 'users', count(*) FROM users
  UNION ALL SELECT 'clients', count(*) FROM clients
  UNION ALL SELECT 'grants', count(*) FROM grants
  UNION ALL SELECT 'refresh_tokens', count(*) FROM refresh_tokens
  UNION ALL SELECT 'migrations', count(*) FROM schema_migrations"
echo "Restore worked"
