# Rekeyed: an OpenID Connect provider

The service behind a "Sign in with ..." button. Apps send people here to sign in, and get back a signed ID token and a refresh token that can't be quietly stolen.

TypeScript, Express and PostgreSQL. The protocol code is written from the standards. Cryptography comes from [`jose`](https://github.com/panva/jose) and [SimpleWebAuthn](https://simplewebauthn.dev).

**Live:** https://auth.rekeyed.duckdns.org, on AWS. Every push to `main` is tested and then deployed.

## Try it

- **[Replay a stolen token](https://auth.rekeyed.duckdns.org/demo):** play both the app and the thief, and watch the session get shut down. No account needed.
- **Single sign-on:** sign in to [demo app A](https://demo-a.rekeyed.duckdns.org), then open [demo app B](https://demo-b.rekeyed.duckdns.org). The second one doesn't ask.

## Run it yourself

Needs Docker.

```bash
cp .env.example .env
docker compose --profile demo up --build --wait app demo-a demo-b
```

The provider is at http://localhost:3000, and the demo apps are at http://localhost:3001 and http://localhost:3002. Codes aren't emailed locally; read them with `docker compose logs app`.

## What it does

| Area | Details |
|---|---|
| Protocol | Authorization code flow, discovery, userinfo, revocation, logout. PKCE is required unless a client opts out. |
| Refresh tokens | Work once. Reusing one cancels its whole family and records a security event. |
| Sign-in | Emailed 6-digit codes and passkeys. No passwords. |
| Account page | Name, passkeys, active sessions, sign out everywhere, delete account |
| Signing keys | RS256. A new key is published before it signs anything, so rotation signs nobody out. |

## How replay detection works

```mermaid
sequenceDiagram
    participant App
    participant Thief
    participant Provider
    App->>Provider: refresh with token 1
    Provider-->>App: token 2
    Note over Thief: has a copy of token 1
    Thief->>Provider: refresh with token 1
    Provider-->>Thief: rejected, family cancelled
    App->>Provider: refresh with token 2
    Provider-->>App: rejected, the user signs in again
```

Each family of tokens has one database row. Rotation, replay and sign-out all lock that row first, so simultaneous requests take turns. For 10 seconds after a token is used, using it again counts as two requests crossing: the caller gets a one-minute access token and never a refresh token.

## Conformance

The live site passes the OpenID Foundation's Basic OP and Config OP conformance tests, run on certification.openid.net on 1 January 2027: 36 tests, none failed. GitHub Actions repeats them on every change. Results and warnings: [conformance/README.md](conformance/README.md).

## Architecture

```mermaid
flowchart LR
    Browser --> Caddy
    Apps[Client apps] --> Caddy
    subgraph One EC2 server
        Caddy[Caddy, HTTPS] --> App[Provider]
        App --> DB[(PostgreSQL)]
    end
    App --> SSM[Parameter Store, signing keys]
    App --> Mail[Gmail over SMTP, emailed codes]
    DB --> S3[S3, nightly backup]
```

## Known limits

- A revoked user can keep using an access token for up to 5 minutes in apps that only check its signature. `/userinfo` refuses it immediately.
- If the server is down, nobody can sign in or refresh. Apps keep working until their access tokens run out, at most 5 minutes.
- Someone who knows your email address can use up its hourly codes. Passkeys still work then.
- Codes are sent from a Gmail account, which allows about 500 emails a day. After that, only passkeys work until the next day.
- Only apps with a server can use it. There is no support for browser-only or mobile apps, which can't keep a secret.

More in the [threat model](THREAT_MODEL.md).

## Work on it

Needs Node 24 or newer.

```bash
npm install
docker compose up --wait db
mkdir -p keys && npm run --silent keys:generate > keys/dev.json
npm run migrate
npm run dev
```

| Command | What it does |
|---|---|
| `npm test` | All tests, against a real PostgreSQL. Needs `DATABASE_URL` from `.env.example`. |
| `npm run lint`, `npm run typecheck` | Static checks |
| `npm run conformance:up`, then `npm run conformance` | The official test suite, with Docker and Chrome |
| `npm run client:register -- --id ID --name NAME --redirect URL` | Adds an app and prints its secret once |

Tests create a throwaway database and drop it afterwards.

Migrations are SQL files in `migrations/`. Don't edit one that has been deployed; add a new one. Each must also work with the previous version of the code, because a failed deploy goes back to it.

### Rotate the signing key

1. Add a key to the set: `npm run --silent keys:generate -- --add < old.json > new.json`
2. Restart with the new set. The new key is published but not used yet.
3. Wait at least 5 minutes, so apps can fetch it.
4. Run `npm run keys:activate-next`. The old key stays published for a day.

## Folders

`src/` code · `tests/` tests · `conformance/` official test suite · `deploy/` production setup · `infra/` AWS · `load/` load test
