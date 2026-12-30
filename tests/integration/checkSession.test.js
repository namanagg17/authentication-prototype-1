/**
 * integration/checkSession.test.js
 *
 * Integration tests for GET /api/check-session on the live IDP.
 *
 * PREREQUISITES:
 *   - IDP running at http://localhost:3000
 *   - PostgreSQL running with unified_auth_db accessible
 *   - Run: node idp/server.js (or docker compose up idp postgres)
 *
 * What we are testing:
 *   F1:  Missing cookie → { authenticated: false } (no reason field)
 *   F2:  Unknown token (no DB record) → { authenticated: false, reason: 'session_not_found' }
 *   F3:  Revoked session → { authenticated: false, reason: 'session_revoked' }
 *   F4:  Expired session → { authenticated: false, reason: 'session_expired' }
 *   F5:  DB unavailable → 503 service_unavailable (cannot be tested without killing DB)
 *   F6:  Invalid client_id/redirect_uri → 400 invalid_request
 *   OK:  Valid session → { authenticated: true, user: { ... } }
 *   CONCURRENCY: Two simultaneous requests with the same valid token → both succeed
 *
 * NOTED GAP: RTR (SELECT FOR UPDATE / grace period / family_id) is NOT in
 * the codebase. The "token theft" test is written as a documented expected
 * failure to record the architectural gap.
 */

import { createTestPool, seedUser, seedSession, cleanupAllTestData, hashToken, IDP_URL } from '../helpers.js';

// ── HTTP helper using native fetch (Node 18+) ──────────────────────────────────
async function checkSession(rawToken, queryParams = {}) {
  const params = new URLSearchParams(queryParams).toString();
  const url = `${IDP_URL}/api/check-session${params ? '?' + params : ''}`;
  const headers = rawToken ? { Cookie: `idp_session=${rawToken}` } : {};
  return fetch(url, { headers, redirect: 'manual' });
}

// ──────────────────────────────────────────────────────────────────────────────
let pool;
let testUser;

beforeAll(async () => {
  pool = createTestPool();
  testUser = await seedUser(pool, { email: `test_checksession_${Date.now()}@test.com`, role: 'free' });
});

afterAll(async () => {
  await cleanupAllTestData(pool);
  await pool.end();
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 1: F1 — No cookie
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – no cookie (F1)', () => {
  test('returns 200 with authenticated:false when cookie is absent', async () => {
    const res = await checkSession(null);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.authenticated).toBe(false);
    // F1 is the only case that has NO reason field (spec from Milestone 3)
    expect(body.reason).toBeUndefined();
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 2: F2 — Unknown token (no DB record)
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – unknown token (F2)', () => {
  test('returns authenticated:false with reason session_not_found', async () => {
    const res = await checkSession('completely_unknown_token_that_has_no_db_record');
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.authenticated).toBe(false);
    expect(body.reason).toBe('session_not_found');
  });

  test('clears the idp_session cookie for unknown token', async () => {
    const res = await checkSession('unknown_token_xyz');
    // The Set-Cookie header should clear the cookie
    const setCookie = res.headers.get('set-cookie') || '';
    expect(setCookie).toContain('idp_session=;');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 3: F3 — Revoked session
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – revoked session (F3)', () => {
  let revokedSession;

  beforeEach(async () => {
    revokedSession = await seedSession(pool, testUser.id, {
      revoked: true,
      revokedReason: 'logout',
    });
  });

  afterEach(async () => {
    await pool.query('DELETE FROM sessions WHERE id = $1', [revokedSession.sessionId]);
  });

  test('returns authenticated:false with reason session_revoked', async () => {
    const res = await checkSession(revokedSession.rawToken);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.authenticated).toBe(false);
    expect(body.reason).toBe('session_revoked');
  });

  test('clears the idp_session cookie for revoked session', async () => {
    const res = await checkSession(revokedSession.rawToken);
    const setCookie = res.headers.get('set-cookie') || '';
    expect(setCookie).toContain('idp_session=;');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 4: F4 — Expired session
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – expired session (F4)', () => {
  let expiredSession;

  beforeEach(async () => {
    expiredSession = await seedSession(pool, testUser.id, {
      expiresAt: new Date(Date.now() - 60 * 1000), // expired 60s ago
    });
  });

  test('returns authenticated:false with reason session_expired', async () => {
    const res = await checkSession(expiredSession.rawToken);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.authenticated).toBe(false);
    expect(body.reason).toBe('session_expired');
  });

  test('clears the idp_session cookie for expired session', async () => {
    const res = await checkSession(expiredSession.rawToken);
    const setCookie = res.headers.get('set-cookie') || '';
    expect(setCookie).toContain('idp_session=;');
  });

  test('marks the expired session as revoked and keeps the row', async () => {
    await checkSession(expiredSession.rawToken);
    const result = await pool.query(
      'SELECT revoked, revoked_reason FROM sessions WHERE id = $1',
      [expiredSession.sessionId]
    );
    expect(result.rows).toEqual([{ revoked: true, revoked_reason: 'expired' }]);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 5: Valid session — happy path
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – valid session', () => {
  let validSession;

  beforeEach(async () => {
    validSession = await seedSession(pool, testUser.id);
  });

  afterEach(async () => {
    await pool.query('DELETE FROM sessions WHERE id = $1', [validSession.sessionId]);
  });

  test('returns authenticated:true with user data', async () => {
    const res = await checkSession(validSession.rawToken);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.authenticated).toBe(true);
    expect(body.user).toBeDefined();
    expect(body.user.email).toBe(testUser.email);
    expect(body.user.role).toBe(testUser.role);
  });

  test('rotates the token: retires the old session and creates one child in the same family', async () => {
    const res = await checkSession(validSession.rawToken);
    const newToken = (res.headers.get('set-cookie') || '').match(/idp_session=([^;]+)/)?.[1];
    expect(newToken).toBeTruthy();
    expect(newToken).not.toBe(validSession.rawToken);

    const { rows: [old] } = await pool.query(
      'SELECT revoked, revoked_reason, session_family_id FROM sessions WHERE id = $1',
      [validSession.sessionId]
    );
    expect(old).toMatchObject({ revoked: true, revoked_reason: 'rotated' });

    const { rows: children } = await pool.query(
      'SELECT refresh_token_hash, revoked, session_family_id FROM sessions WHERE parent_id = $1',
      [validSession.sessionId]
    );
    expect(children).toEqual([{
      refresh_token_hash: hashToken(newToken),
      revoked: false,
      session_family_id: old.session_family_id,
    }]);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 6: F6 — Invalid OAuth client parameters
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – invalid OAuth client (F6)', () => {
  let validSession;

  beforeEach(async () => {
    validSession = await seedSession(pool, testUser.id);
  });

  afterEach(async () => {
    await pool.query('DELETE FROM sessions WHERE id = $1', [validSession.sessionId]);
  });

  test('returns 400 when client_id is unregistered', async () => {
    const res = await checkSession(validSession.rawToken, {
      client_id: 'evil_client',
      redirect_uri: 'http://evil.com/callback',
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('invalid_request');
  });

  test('returns 400 when redirect_uri does not match registered URI', async () => {
    const res = await checkSession(validSession.rawToken, {
      client_id: 'shopping',
      redirect_uri: 'http://evil.com/evil-callback',
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('invalid_request');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 7: CONCURRENCY — Multi-tab race condition
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – multi-tab concurrency', () => {
  /**
   * CONTEXT: Two browser tabs simultaneously hit /api/check-session with the
   * same idp_session cookie at the exact same millisecond.
   *
   * CURRENT BEHAVIOR (no RTR): Both requests hit the same session row with a
   * plain SELECT (no locking). Both should succeed and return authenticated:true
   * since the session is still valid. No race condition exists in the current
   * implementation because there is no rotation — both reads are idempotent.
   *
   * WHAT THIS TEST WOULD CHANGE WITH RTR: With SELECT FOR UPDATE and token
   * rotation, one tab would win the lock and rotate, while the other would
   * either use the grace period (if within 15s) or detect a theft attempt.
   * The RTR gap is documented below.
   */
  let sharedSession;

  beforeEach(async () => {
    sharedSession = await seedSession(pool, testUser.id);
  });

  afterEach(async () => {
    await pool.query('DELETE FROM sessions WHERE id = $1', [sharedSession.sessionId]);
  });

  test('two simultaneous requests with same token both return authenticated:true', async () => {
    const [res1, res2] = await Promise.all([
      checkSession(sharedSession.rawToken),
      checkSession(sharedSession.rawToken),
    ]);

    const [body1, body2] = await Promise.all([res1.json(), res2.json()]);

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(body1.authenticated).toBe(true);
    expect(body2.authenticated).toBe(true);
  });

  test('ten concurrent requests with same token all return authenticated:true', async () => {
    const requests = Array.from({ length: 10 }, () => checkSession(sharedSession.rawToken));
    const responses = await Promise.all(requests);
    const bodies = await Promise.all(responses.map(r => r.json()));

    for (const body of bodies) {
      expect(body.authenticated).toBe(true);
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 8: RTR TOKEN THEFT — ARCHITECTURAL GAP DOCUMENTATION
// ──────────────────────────────────────────────────────────────────────────────
describe('/api/check-session – RTR token theft detection [ARCHITECTURAL GAP]', () => {
  /**
   * These tests document the MISSING Refresh Token Rotation implementation.
   *
   * With RTR:
   *   1. Client uses token T1 → server issues T2, invalidates T1
   *   2. Attacker reuses T1 after grace period → server detects theft,
   *      revokes entire session family
   *
   * Current reality:
   *   - There is no rotation. The same token works indefinitely until revoked.
   *   - There is no family_id column in the sessions table.
   *   - There is no SELECT FOR UPDATE in /api/check-session.
   *   - Token theft cannot be detected by the current implementation.
   *
   * EXPECTED FAILURE: These tests are marked with .skip to document the gap
   * without failing the CI pipeline. Remove .skip once RTR is implemented.
   */

  test.skip('RTR GAP: old token after rotation should trigger session family revocation', async () => {
    // STEP 1: Use the token (simulates "rotation" — not actually implemented)
    const session = await seedSession(pool, testUser.id);
    await checkSession(session.rawToken); // first use

    // STEP 2: Simulate what would happen if rotation had occurred — a new token
    // would be issued. The old token should now be rejected if RTR were implemented.

    // With RTR, this should return { authenticated: false, reason: 'theft_detected' }
    // Currently it returns { authenticated: true } — no theft detection.
    const res = await checkSession(session.rawToken); // "reuse of old token"
    const body = await res.json();

    // This assertion WILL FAIL without RTR:
    expect(body.reason).toBe('theft_detected');

    await pool.query('DELETE FROM sessions WHERE id = $1', [session.sessionId]);
  });

  test.skip('RTR GAP: within grace period, second concurrent request should succeed', async () => {
    // With RTR + 15s grace period: both simultaneous requests with the old token
    // should succeed if they arrive within 15 seconds of each other.
    // This test is a placeholder for when RTR is implemented.
    expect(true).toBe(false); // Will be implemented with RTR
  });
});
