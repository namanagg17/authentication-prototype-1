#!/bin/sh
# Runs once, when the database is first created. The app's role is not a superuser.
set -eu
psql --set ON_ERROR_STOP=1 --username postgres --set "password=$DB_APP_PASSWORD" <<'SQL'
CREATE ROLE oidc_app LOGIN PASSWORD :'password';
CREATE DATABASE oidc OWNER oidc_app;
REVOKE CONNECT ON DATABASE oidc FROM PUBLIC;
SQL
