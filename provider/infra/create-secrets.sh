#!/bin/bash
# Creates the production secrets in AWS Parameter Store, encrypted. Existing ones are kept.
# Values are never printed or passed as command-line arguments. Run once, from provider/, in a
# terminal: it asks for the password of the mailbox that sends sign-in codes.
set -euo pipefail

# The AWS CLI can't read a parameter from a pipe. mktemp makes files only you can read.
file=$(mktemp)
trap 'rm -f "$file"' EXIT

put() {
  tr -d '\r\n' > "$file"
  if aws ssm get-parameter --name "/oidc/$1" --query Parameter.Name --output text > /dev/null 2>&1; then
    echo "/oidc/$1 already exists, kept"
    return
  fi
  [ -s "$file" ] || { echo "/oidc/$1 is empty, not created" >&2; exit 1; }
  aws ssm put-parameter --name "/oidc/$1" --type SecureString --value "file://$file" > /dev/null
  echo "/oidc/$1 created"
}

npm run --silent keys:generate | put signing-keys
for name in db-admin-password db-app-password demo-a-secret demo-b-secret; do
  openssl rand -hex 32 | put "$name"
done

read -rsp "App password of the sending mailbox (hidden while you paste): " smtp_password
echo
# Google shows app passwords with spaces that aren't part of them.
printf '%s' "$smtp_password" | tr -d '[:space:]' | put smtp-password
