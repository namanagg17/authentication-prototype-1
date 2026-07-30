# Prototype 1 — Test Suite

Automated tests for the Prototype 1 SSO system. Tests cover unit logic, integration with the live IDP, and security properties.

---

## Structure

```
tests/
├── helpers.js                      # Shared utilities (DB pool, JWT signing, seed/cleanup)
├── package.json                    # Jest config + dependencies
│
├── unit/
│   ├── retryFetch.test.js          # retryFetch logic in shared-auth/oauthCallback.js
│   ├── middleware.test.js          # createAuthenticateJWTMiddleware error paths
│   └── cleanupWorker.test.js       # startCleanupWorker resilience
│
└── integration/
    ├── checkSession.test.js        # /api/check-session failure reasons + concurrency
    ├── auth.test.js                # Login, logout, /api/me, JWKS, /oauth/token
    └── security.test.js            # RBAC, audience isolation, CSRF gap, injection
```

---

## Prerequisites

### Unit tests — no services required
The unit tests mock the database and HTTP layer. They run entirely offline.

### Integration tests — services must be running
```bash
# Option A: Docker (recommended)
docker compose up --build

# Option B: Manual
node idp/server.js         # :3000
node shopping-service/server.js   # :3001
node prime-service/server.js      # :3002
node music-service/server.js      # :3003
```

---

## Running Tests

```bash
cd tests
npm install

# Unit tests only (no services needed)
npm run test:unit

# Integration tests (requires services running)
npm run test:integration

# All tests
npm test
```

---

## What Each Test File Covers

### `unit/retryFetch.test.js` (16 tests)
Tests the `retryFetch` logic inside `shared-auth/oauthCallback.js` by injecting a fake `globalThis.fetch`.

| Test | What it verifies |
|---|---|
| Missing code → 400, no fetch call | F7: logical error, not retried |
| Successful exchange → cookie set + redirect | Happy path unchanged |
| POST sent to correct URL with correct body | Request format validation |
| IDP returns 400 → exactly 1 fetch call, returns 400 | F9: logical rejection, not retried |
| ECONNREFUSED → exactly 3 fetch calls, returns 503 | F8: transient, retried 3× |
| Succeeds on 3rd attempt after 2 failures | F8 recovery |
| Non-TypeError → exactly 1 fetch call, returns 503 | Non-transient, not retried |
| No-cause TypeError → retried 3× | Unknown network error is transient |
| Hard cap: never >3 calls | Infinite retry prevention |

### `unit/middleware.test.js` (18 tests)
Tests `createAuthenticateJWTMiddleware` using injectable `getKey` callbacks.

| Test | What it verifies |
|---|---|
| No cookie → 401 unauthorized | F10 |
| No cookie → next() not called | next() gate |
| Valid JWT → next() called, req.user populated | Happy path |
| Valid JWT → cookie not cleared | Cookie preservation |
| Expired JWT → 401 token_expired | F12 distinction |
| Expired JWT → cookie cleared | Stale token eviction |
| Tampered JWT → 401 invalid_token | F11 |
| Garbage string → 401 invalid_token | F11 malformed |
| JwksError → 503 jwks_unavailable | F13 |
| JwksError → cookie NOT cleared | CRITICAL: token may recover |
| SigningKeyNotFoundError → 503 | F13 variant |
| music JWT on prime middleware → 401 | Lateral session riding prevention |
| shopping JWT on music middleware → 401 | Audience isolation |
| prime JWT accepted by prime, rejected by shopping | Cross-service enforcement |
| Wrong issuer → 401 invalid_token | Issuer validation |

### `unit/cleanupWorker.test.js` (12 tests)

| Test | What it verifies |
|---|---|
| setInterval called with 15-minute delay | Correct scheduling |
| intervalId.unref() called | Process exit not blocked |
| No queries on startup | First run is deferred |
| Sessions DELETE runs | Correct SQL predicate |
| auth_codes DELETE runs | Correct SQL predicate |
| Both queries in one run | Coverage of both tables |
| Session error → auth_codes still runs | Per-query resilience |
| Session error → process doesn't crash | Resilience guarantee |
| auth_codes error → sessions still ran | Per-query resilience |
| auth_codes error → process doesn't crash | Resilience guarantee |
| Both errors → process doesn't crash | Combined failure resilience |

### `integration/checkSession.test.js` (15 tests + 2 skipped RTR gap)

| Test | What it verifies |
|---|---|
| No cookie → 200 `{ authenticated: false }`, no reason | F1 |
| Unknown token → `reason: 'session_not_found'` | F2 |
| Unknown token → idp_session cookie cleared | F2 cookie clearing |
| Revoked session → `reason: 'session_revoked'` | F3 |
| Revoked session → cookie cleared | F3 cookie clearing |
| Expired session → `reason: 'session_expired'` | F4 |
| Expired session → cookie cleared | F4 cookie clearing |
| Expired session → DB record deleted | F4 DB cleanup |
| Valid session → `authenticated: true` + user data | Happy path |
| Valid session → `last_used_at` updated | Activity tracking |
| Invalid client_id → 400 invalid_request | F6 |
| Invalid redirect_uri → 400 | F6 variant |
| 2 simultaneous requests → both succeed | Multi-tab race |
| 10 simultaneous requests → all succeed | Concurrency stress |
| *(skipped)* RTR theft detection | Architectural gap documented |
| *(skipped)* RTR grace period | Architectural gap documented |

### `integration/auth.test.js` (21 tests)
Full authentication flow + database verification.

### `integration/security.test.js` (11 tests + 2 skipped)
RBAC, CSRF gap documentation, audience isolation, SQL injection, session replay.

---

## Architectural Gaps Documented by Tests

### 1. RTR Not Implemented
**Location:** `integration/checkSession.test.js`, skipped tests at bottom.

`/api/check-session` uses a plain `SELECT` — no `SELECT FOR UPDATE`, no `family_id`, no 15-second grace period. Token theft cannot be detected. The skipped tests document what should happen once RTR is implemented.

### 2. CSRF State Validation Missing
**Location:** `integration/security.test.js`, Suite 2.

`oauthCallback.js` reads `state` from the query string but never validates it against a stored nonce. An attacker can inject their own authorization code into a victim's callback without detection. The test confirms this and logs a warning. A `.skip` test documents the correct behavior once CSRF protection is added.

### 3. `createAuthCode` Typo in server.js
**Location:** `idp/server.js` line 139.

The INSERT statement uses column name `redfirect_uri` (typo) instead of `redirect_uri`. This will cause a DB error whenever `/api/check-session` tries to create an authorization code for a service. Not currently tested because the DB column was created correctly, so the insert fails at runtime rather than test-time. Flagged here for awareness.

---

## Environment Variables

Tests read from environment (all have defaults):

| Variable | Default | Purpose |
|---|---|---|
| `DB_HOST` | `localhost` | PostgreSQL host |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_USER` | `postgres` | PostgreSQL user |
| `DB_PASSWORD` | `postgres` | PostgreSQL password |
| `IDP_URL` | `http://localhost:3000` | IDP base URL |
| `SHOPPING_URL` | `http://localhost:3001` | Shopping service URL |
| `PRIME_URL` | `http://localhost:3002` | Prime service URL |
| `MUSIC_URL` | `http://localhost:3003` | Music service URL |
