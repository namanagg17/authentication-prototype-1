import { afterAll, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import { cleanUp } from '../../src/cleanup.js';
import { sha256 } from '../../src/crypto.js';
import { RATE_LIMITS } from '../../src/rate-limit.js';
import { createHarness, SAME_ORIGIN, type Harness } from '../support/harness.js';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(() => h.close());
beforeEach(async () => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  await h.db.query('DELETE FROM rate_limits');
});

interface Answer {
  token: string;
  status: number;
  body: { refresh_token?: string; error?: string };
  family: { revokedReason: string | null; tokens: object[] };
}
const post = async (path: string, body: object = {}) =>
  (await h.newBrowser().post(path).set(SAME_ORIGIN).send(body)).body as Answer;

test('a visitor can watch a replay shut the session down', async () => {
  const { token } = await post('/demo/start');
  const rotated = await post('/demo/refresh', { token });
  await h.db.query(`UPDATE refresh_tokens SET rotated_at = now() - interval '11 seconds' WHERE token_hash = $1`, [sha256(token)]);

  const replay = await post('/demo/refresh', { token });
  const newest = await post('/demo/refresh', { token: rotated.body.refresh_token ?? '' });

  expect(replay).toMatchObject({ status: 400, family: { revokedReason: 'refresh_token_replayed' } });
  expect(newest).toMatchObject({ status: 400, body: { error: 'invalid_grant' } });
});

test("a real user's token is neither shown nor used", async () => {
  const app = await h.addClient('app');
  const { tokens } = await h.getTokens(app);

  const answer = await post('/demo/refresh', { token: tokens.refresh_token ?? '' });

  expect(answer).toEqual({ error: 'demo_expired' });
  await h.refresh(app, tokens.refresh_token ?? '').expect(200);
});

test('nobody can sign in as the demo app', async () => {
  for (const secret of ['none', '']) {
    await h.postToken({ id: 'replay-demo', secret, redirectUri: '' }, { grant_type: 'refresh_token' }).expect(401);
  }
});

test('demo accounts are deleted when they expire, and real ones are not', async () => {
  await h.signIn(h.newBrowser(), 'real@example.com');
  await post('/demo/start');
  await h.db.query(`UPDATE users SET demo_expires_at = now() - interval '1 second' WHERE demo_expires_at IS NOT NULL`);

  await cleanUp(h.db);

  const { rows } = await h.db.query(`SELECT count(*) FILTER (WHERE demo_expires_at IS NOT NULL)::int AS demo, count(*) FILTER (WHERE email = 'real@example.com')::int AS "real" FROM users`);
  expect(rows).toEqual([{ demo: 0, real: 1 }]);
});

test('one visitor cannot create unlimited demo accounts', async () => {
  for (let i = 0; i < RATE_LIMITS.demoPerIp.max; i += 1) expect((await post('/demo/start')).token).toBeTruthy();

  expect(await post('/demo/start')).toEqual({ error: 'too_many_attempts' });
});
