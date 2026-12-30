import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { sha256 } from '../../src/crypto.js';
import { withTransaction } from '../../src/db.js';
import { endSessions } from '../../src/sessions.js';
import { GRACE_SECONDS } from '../../src/tokens.js';
import { createHarness, type Harness, type TestClient } from '../support/harness.js';

let h: Harness;
let app: TestClient;
let otherApp: TestClient;

beforeAll(async () => {
  h = await createHarness();
  app = await h.addClient('app');
  otherApp = await h.addClient('other');
});
afterAll(() => h.close());
beforeEach(() => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
});

type Tokens = Record<string, string>;

async function start(): Promise<{ t1: string; access: string }> {
  const { tokens } = await h.getTokens(app);
  return { t1: tokens.refresh_token ?? '', access: tokens.access_token ?? '' };
}

async function rotate(token: string): Promise<string> {
  const res = await h.refresh(app, token).expect(200);
  return (res.body as Tokens).refresh_token ?? '';
}

/** Moves the clock for one token instead of sleeping through the window. */
async function setRotatedSecondsAgo(token: string, seconds: number): Promise<void> {
  const { rowCount } = await h.db.query(
    `UPDATE refresh_tokens SET rotated_at = now() - make_interval(secs => $2)
     WHERE token_hash = $1 AND rotated_at IS NOT NULL`,
    [sha256(token), seconds],
  );
  expect(rowCount).toBe(1);
}

async function family(token: string) {
  const { rows } = await h.db.query<{ current: boolean; revokedReason: string | null; grantId: string }>(
    `SELECT t.rotated_at IS NULL AS current, g.revoked_reason AS "revokedReason", g.id AS "grantId"
     FROM refresh_tokens t JOIN grants g ON g.id = t.grant_id
     WHERE g.id = (SELECT grant_id FROM refresh_tokens WHERE token_hash = $1)`,
    [sha256(token)],
  );
  return rows;
}

describe('rotation', () => {
  test('each refresh returns a new token and retires the old one', async () => {
    const { t1 } = await start();

    const res = await h.refresh(app, t1).expect(200);

    const body = res.body as Tokens;
    expect(body.refresh_token).not.toBe(t1);
    expect(body).toMatchObject({ token_type: 'Bearer', expires_in: 300 });
    expect(res.headers['cache-control']).toBe('no-store');
    expect((await family(t1)).filter((token) => token.current)).toHaveLength(1);
  });

  test('20 simultaneous refreshes with one token create exactly one new refresh token', async () => {
    const { t1 } = await start();
    const [row] = await family(t1);

    // Hold the family's lock until the requests have piled up, so they really overlap.
    const blocker = await h.db.connect();
    await blocker.query('BEGIN');
    await blocker.query('SELECT 1 FROM grants WHERE id = $1 FOR UPDATE', [row?.grantId]);
    const pending = Array.from({ length: 20 }, () => h.refresh(app, t1).then((res) => res));
    await new Promise((resolve) => setTimeout(resolve, 300));
    await blocker.query('COMMIT');
    blocker.release();
    const responses = await Promise.all(pending);

    expect(responses.map((res) => res.status)).toEqual(Array(20).fill(200));
    expect(responses.filter((res) => (res.body as Tokens).refresh_token)).toHaveLength(1);
    expect(await family(t1)).toHaveLength(2);
  });

  test('can narrow the scope but never widen it', async () => {
    const { t1 } = await start();

    const wider = await h.refresh(app, t1, { scope: 'openid admin' }).expect(400);
    const narrower = await h.refresh(app, t1, { scope: 'openid' }).expect(200);

    expect((wider.body as Tokens).error).toBe('invalid_scope');
    expect((narrower.body as Tokens).scope).toBe('openid');
  });

  test.each([
    ['unused for too long', 'UPDATE refresh_tokens SET expires_at = now() WHERE token_hash = $1'],
    [
      'past the absolute limit',
      'UPDATE grants SET expires_at = now() WHERE id = (SELECT grant_id FROM refresh_tokens WHERE token_hash = $1)',
    ],
  ])('a token %s is rejected', async (_case, sql) => {
    const { t1 } = await start();
    await h.db.query(sql, [sha256(t1)]);

    const res = await h.refresh(app, t1).expect(400);

    expect((res.body as Tokens).error).toBe('invalid_grant');
  });
});

describe('replay', () => {
  test('after the window, revokes the family and the newest token stops working too', async () => {
    const { t1 } = await start();
    const t2 = await rotate(t1);
    const newest = (await h.refresh(app, t2).expect(200)).body as Tokens;
    await setRotatedSecondsAgo(t1, GRACE_SECONDS + 1);

    const replay = await h.refresh(app, t1).expect(400);

    expect((replay.body as Tokens).error).toBe('invalid_grant');
    await h.refresh(app, newest.refresh_token ?? '').expect(400);
    await h.userInfo(newest.access_token ?? '').expect(401);
    const [row] = await family(t1);
    expect(row?.revokedReason).toBe('refresh_token_replayed');
    const events = await h.db.query('SELECT type FROM security_events WHERE grant_id = $1', [row?.grantId]);
    expect(events.rows).toEqual([{ type: 'refresh_token_replayed' }]);
  });

  test('inside the window, never returns a refresh token', async () => {
    const { t1 } = await start();
    const t2 = await rotate(t1);
    await setRotatedSecondsAgo(t1, GRACE_SECONDS - 3);

    const late = await h.refresh(app, t1).expect(200);

    expect(late.body).not.toHaveProperty('refresh_token');
    expect(late.body).not.toHaveProperty('id_token');
    expect(late.body).toMatchObject({ expires_in: 60 });
    expect(await family(t1)).toHaveLength(2);
    await h.refresh(app, t2).expect(200);
  });

  test("leaves the user's other apps and sign-ins alone", async () => {
    const { tokens, browser } = await h.getTokens(app);
    const other = (await h.exchange(otherApp, await h.getCode(browser, otherApp)).expect(200)).body as Tokens;
    await rotate(tokens.refresh_token ?? '');
    await setRotatedSecondsAgo(tokens.refresh_token ?? '', GRACE_SECONDS + 1);

    await h.refresh(app, tokens.refresh_token ?? '').expect(400);

    await h.refresh(otherApp, other.refresh_token ?? '').expect(200);
  });

  test("app A's token fails when app B presents it, and still works for app A", async () => {
    const { t1 } = await start();

    const stolen = await h.refresh(otherApp, t1).expect(400);

    expect((stolen.body as Tokens).error).toBe('invalid_grant');
    await h.refresh(app, t1).expect(200);
  });
});

describe('ending access', () => {
  test('an app can revoke its own refresh token but not another app’s', async () => {
    const { t1, access } = await start();
    const revoke = (client: TestClient) =>
      h.newBrowser().post('/revoke').auth(client.id, client.secret).type('form').send({ token: t1 });

    await revoke(otherApp).expect(200);
    await h.userInfo(access).expect(200);
    await revoke(app).expect(200);

    await h.userInfo(access).expect(401);
    await h.refresh(app, t1).expect(400);
  });

  test('signing out during a code exchange also cancels the tokens being created', async () => {
    const browser = h.newBrowser();
    await h.signIn(browser);
    const code = await h.getCode(browser, app);
    const { rows } = await h.db.query<{ sessionId: string }>(
      'SELECT session_id AS "sessionId" FROM auth_codes WHERE code_hash = $1',
      [sha256(code.code)],
    );
    const sessionId = rows[0]?.sessionId ?? '';

    const [exchanged] = await Promise.all([
      h.exchange(app, code).then((res) => res),
      withTransaction(h.db, (tx) => endSessions(tx, { sessionId }, 'signed_out')),
    ]);

    // Whichever came first, nothing usable may be left.
    const { rowCount } = await h.db.query(
      'SELECT 1 FROM grants WHERE session_id = $1 AND revoked_at IS NULL',
      [sessionId],
    );
    expect(rowCount).toBe(0);
    if (exchanged.status === 200) {
      await h.refresh(app, (exchanged.body as Tokens).refresh_token ?? '').expect(400);
    }
  });
});
