/**
 * integration/replay.test.js
 *
 * Refresh token replay detection and the 15-second grace window
 * (idp/services/rotationService.js), tested against the live IDP and PostgreSQL.
 *
 * T1, T2, T3 are successive tokens of one login (a "family"). Each use of
 * /api/check-session retires the current token and issues the next one.
 *
 * Tests move `rotated_at` into the past instead of sleeping through the window.
 */
import crypto from 'crypto';
import {
  createTestPool, seedUser, cleanupAllTestData, hashToken, generatePKCE, sleep, IDP_URL,
} from '../helpers.js';

const GRACE_PERIOD_SECONDS = 15;
const AFTER_WINDOW = GRACE_PERIOD_SECONDS + 1;
const INSIDE_WINDOW = GRACE_PERIOD_SECONDS - 3; // leaves time for a slow request

let pool;
let user;

beforeAll(async () => {
  pool = createTestPool();
  user = await seedUser(pool, { email: `test_replay_${crypto.randomUUID()}@test.com` });
});

afterAll(async () => {
  await cleanupAllTestData(pool);
  await pool.end();
});

function sessionCookie(res) {
  return (res.headers.get('set-cookie') || '').match(/idp_session=([^;]+)/)?.[1];
}

async function login() {
  const res = await fetch(`${IDP_URL}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: user.email, password: 'password123' }),
  });
  return sessionCookie(res);
}

async function checkSession(token, query = {}) {
  const res = await fetch(`${IDP_URL}/api/check-session?${new URLSearchParams(query)}`, {
    headers: { Cookie: `idp_session=${token}` },
  });
  return { body: await res.json(), newToken: sessionCookie(res) };
}

async function rotate(token) {
  const { newToken } = await checkSession(token);
  expect(newToken).toBeTruthy();
  return newToken;
}

async function setRotatedSecondsAgo(token, seconds) {
  const result = await pool.query(
    `UPDATE sessions SET rotated_at = NOW() - make_interval(secs => $2)
     WHERE refresh_token_hash = $1 AND revoked_reason = 'rotated'`,
    [hashToken(token), seconds]
  );
  expect(result.rowCount).toBe(1);
}

async function getFamily(token) {
  const { rows } = await pool.query(
    `SELECT id, user_id, revoked, revoked_reason, session_family_id, expires_at FROM sessions
     WHERE session_family_id = (SELECT session_family_id FROM sessions WHERE refresh_token_hash = $1)`,
    [hashToken(token)]
  );
  return rows;
}

// Holds a rotation open, exactly where the IDP would be mid-transaction, while
// `send` makes a request. Returns the token that rotation creates.
async function duringRotation(token, send) {
  const [{ user_id, session_family_id, expires_at }] = await getFamily(token);
  const t3 = crypto.randomBytes(40).toString('hex');
  const rotation = await pool.connect();
  try {
    await rotation.query('BEGIN');
    const { rows: [parent] } = await rotation.query(
      `UPDATE sessions SET revoked = TRUE, revoked_reason = 'rotated', rotated_at = NOW()
       WHERE refresh_token_hash = $1 RETURNING id`,
      [hashToken(token)]
    );
    await rotation.query(
      `INSERT INTO sessions (user_id, refresh_token_hash, expires_at, session_family_id, parent_id)
       VALUES ($1, $2, $3, $4, $5)`,
      [user_id, hashToken(t3), expires_at, session_family_id, parent.id]
    );
    const response = send();
    await sleep(300); // let the request reach the lock
    await rotation.query('COMMIT');
    return { t3, response };
  } finally {
    rotation.release();
  }
}

function logout(token) {
  return fetch(`${IDP_URL}/logout`, { method: 'POST', headers: { Cookie: `idp_session=${token}` } });
}

function shoppingRequest() {
  return {
    client_id: 'shopping',
    redirect_uri: 'http://localhost:3001/auth/callback',
    code_challenge: generatePKCE().codeChallenge,
    code_challenge_method: 'S256',
  };
}

describe('Replay after the grace window', () => {
  test('revokes the whole family, so the newest token stops working too', async () => {
    const t1 = await login();
    const t2 = await rotate(t1);
    const t3 = await rotate(t2);
    await setRotatedSecondsAgo(t1, AFTER_WINDOW);

    const replay = await checkSession(t1);

    expect(replay.body).toEqual({ authenticated: false, reason: 'replay_attack_detected' });
    expect(replay.newToken).toBeUndefined();
    const family = await getFamily(t1);
    expect(family).toHaveLength(3);
    for (const session of family) {
      expect(session).toMatchObject({ revoked: true, revoked_reason: 'replay_attack_detected' });
    }
    expect((await checkSession(t3)).body).toEqual({ authenticated: false, reason: 'session_revoked' });
    const profile = await fetch(`${IDP_URL}/api/me`, { headers: { Cookie: `idp_session=${t3}` } });
    expect(profile.status).toBe(401);
  });

  test('does not issue a login code for a client app', async () => {
    const t1 = await login();
    await rotate(t1);
    await setRotatedSecondsAgo(t1, AFTER_WINDOW);

    const { body } = await checkSession(t1, shoppingRequest());

    expect(body).toEqual({ authenticated: false, reason: 'replay_attack_detected' });
  });

  test("leaves the user's other logins signed in", async () => {
    const stolen = await login();
    const otherDevice = await login();
    await rotate(stolen);
    await setRotatedSecondsAgo(stolen, AFTER_WINDOW);

    await checkSession(stolen);

    expect((await checkSession(otherDevice)).body.authenticated).toBe(true);
  });

  test('also revokes a token that is being created while the replay arrives', async () => {
    const t1 = await login();
    const t2 = await rotate(t1);
    await setRotatedSecondsAgo(t1, AFTER_WINDOW);
    const { t3, response: replay } = await duringRotation(t2, () => checkSession(t1));

    expect((await replay).body.reason).toBe('replay_attack_detected');
    expect((await checkSession(t3)).body.authenticated).toBe(false);
  });
});

describe('Grace window', () => {
  test('a retired token still works inside the window but never gets a new token', async () => {
    const t1 = await login();
    const t2 = await rotate(t1);
    await setRotatedSecondsAgo(t1, INSIDE_WINDOW);

    const late = await checkSession(t1);

    expect(late.body).toMatchObject({ authenticated: true, user: { email: user.email } });
    expect(late.newToken).toBeUndefined();
    expect(await getFamily(t1)).toHaveLength(2);
    expect((await checkSession(t2)).body.authenticated).toBe(true);
  });

  test('20 simultaneous requests with one token create exactly one new token', async () => {
    const t1 = await login();

    // Hold the row until the requests have piled up, so they really do overlap.
    const blocker = await pool.connect();
    let requests;
    try {
      await blocker.query('BEGIN');
      await blocker.query('SELECT 1 FROM sessions WHERE refresh_token_hash = $1 FOR UPDATE', [hashToken(t1)]);
      requests = Array.from({ length: 20 }, () => checkSession(t1));
      await sleep(300);
      await blocker.query('COMMIT');
    } finally {
      blocker.release();
    }
    const results = await Promise.all(requests);

    expect(results.every(({ body }) => body.authenticated)).toBe(true);
    expect(results.filter(({ newToken }) => newToken)).toHaveLength(1);
    const family = await getFamily(t1);
    expect(family).toHaveLength(2);
    expect(family.filter((session) => !session.revoked)).toHaveLength(1);
  });

  test('does not bring back a session that was logged out', async () => {
    const t1 = await login();
    const t2 = await rotate(t1);
    await logout(t2);

    const { body } = await checkSession(t1);

    expect(body).toEqual({ authenticated: false, reason: 'session_revoked' });
  });

  test('a retired token cannot get a login code, but the new token can', async () => {
    const t1 = await login();
    const t2 = await rotate(t1);

    const retired = await checkSession(t1, shoppingRequest());
    const current = await checkSession(t2, shoppingRequest());

    expect(retired.body).toMatchObject({ authenticated: true, code: null, retry: true });
    expect(current.body.code).toBeTruthy();
  });
});

describe('Logout', () => {
  test('also ends a token that is being created at the same moment', async () => {
    const t1 = await login();

    const { t3, response } = await duringRotation(t1, () => logout(t1));

    expect((await response).status).toBe(200);
    expect((await checkSession(t3)).body).toEqual({ authenticated: false, reason: 'session_revoked' });
  });
});
