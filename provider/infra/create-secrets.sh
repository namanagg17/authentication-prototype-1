#!/bin/bash
# Creates the production secrets in AWS Parameter Store, encrypted. Existing ones are kept.
# Values are never printed or passed as command-line arguments. Run once, from provider/, in a
# terminal: it asks for the password of the mailbox that sends sign-in codes.
set -euo pipefail

put() {
  if aws ssm get-parameter --name "/oidc/$1" --query Parameter.Name --output text > /dev/null 2>&1; then
    echo "/oidc/$1 already exists, kept"
    return
  fi
  node -e '
    const value = require("node:fs").readFileSync(0, "utf8").trim();
    if (!value) process.exit(1);
    console.log(JSON.stringify({ Name: process.argv[1], Type: "SecureString", Value: value }));
  ' "/oidc/$1" | aws ssm put-parameter --cli-input-json file:///dev/stdin > /dev/null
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
