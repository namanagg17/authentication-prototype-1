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
 * Token replay and the grace window are covered in replay.test.js.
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
   * One request wins the row lock and rotates the token. The others wait, then
   * fall inside the 15-second grace window, so every tab stays signed in.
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
