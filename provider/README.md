# oidc-provider

An OpenID Connect provider built from the public standards. The name is a placeholder.

**Status:** Phase 1. The service runs, migrates its database and reports its health. There are no sign-in features yet, and it is not deployed.

## Run it

Needs Docker.

```bash
cp .env.example .env
docker compose up --build --wait app
curl http://127.0.0.1:3000/healthz
```

## Work on it

Needs Node 24 or newer.

```bash
npm install
docker compose up --wait db
export DATABASE_URL=postgres://oidc:localdev@127.0.0.1:5432/oidc
npm run migrate
npm run dev
```

| Command | What it does |
|---|---|
| `npm test` | All tests. Needs the database and `DATABASE_URL`. |
| `npm run test:unit` | Tests that need no database |
| `npm run lint` and `npm run typecheck` | Static checks |

Integration tests create a throwaway database and drop it afterwards, so they never touch development data.

## Migrations

SQL files in `migrations/`, applied in filename order. Each has an `-- Up Migration` and a `-- Down Migration` section. Don't edit one that has been deployed; add a new one.

## Before the first deployment

- [ ] Connect to PostgreSQL as a role that is not a superuser. The local setup uses the image's default user, which is one.
- [ ] Rate-limit or restrict `/healthz` at Caddy, because each call runs a database query.
