import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { cleanUp } from '../../src/cleanup.js';
import { MAX_CODE_ATTEMPTS } from '../../src/login.js';
import { RATE_LIMITS } from '../../src/rate-limit.js';
import { createHarness, SAME_ORIGIN, type Agent, type Harness } from '../support/harness.js';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(() => h.close());
beforeEach(async () => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  await h.db.query('DELETE FROM rate_limits');
});

const askFor = (browser: Agent, email: string, ip = '203.0.113.1') =>
  browser.post('/login/email').set({ ...SAME_ORIGIN, 'X-Forwarded-For': ip }).type('form').send({ email });
const enter = (browser: Agent, code: string, ip = '203.0.113.1') =>
  browser.post('/login/code').set({ ...SAME_ORIGIN, 'X-Forwarded-For': ip }).type('form').send({ code });
const wrongCode = (code: string) => (code === '000000' ? '111111' : '000000');

describe('emailed codes', () => {
  test('sign a new person in and create their account once', async () => {
    const browser = h.newBrowser();
    await askFor(browser, ' New.Person@Example.com ').expect(303);

    await enter(browser, h.emailedCode('new.person@example.com')).expect(303).expect('Location', '/account');

    await h.signIn(h.newBrowser(), 'new.person@example.com');
    const { rows } = await h.db.query('SELECT display_name FROM users WHERE email = $1', [
      'new.person@example.com',
    ]);
    expect(rows).toEqual([{ display_name: 'new.person' }]);
  });

  test('give the same reply whether or not the account exists', async () => {
    await h.signIn(h.newBrowser(), 'known@example.com');

    const known = await askFor(h.newBrowser(), 'known@example.com');
    const unknown = await askFor(h.newBrowser(), 'stranger@example.com');

    expect([known.status, known.headers.location, known.text]).toEqual([
      unknown.status,
      unknown.headers.location,
      unknown.text,
    ]);
  });

  test('only work in the browser that asked', async () => {
    const mine = h.newBrowser();
    const theirs = h.newBrowser();
    await askFor(mine, 'me@example.com');
    await askFor(theirs, 'them@example.com');

    await enter(theirs, h.emailedCode('me@example.com')).expect(400);
    await enter(mine, h.emailedCode('me@example.com')).expect(303);
  });

  test('stop working after five wrong guesses, even sent at the same time', async () => {
    const browser = h.newBrowser();
    await askFor(browser, 'target@example.com');
    const code = h.emailedCode('target@example.com');

    await Promise.all(Array.from({ length: MAX_CODE_ATTEMPTS }, () => enter(browser, wrongCode(code))));

    await enter(browser, code).expect(400);
  });

  test('expire', async () => {
    const browser = h.newBrowser();
    await askFor(browser, 'late@example.com');
    await h.db.query(`UPDATE login_codes SET expires_at = now() WHERE email = 'late@example.com'`);

    await enter(browser, h.emailedCode('late@example.com')).expect(400);
  });

  test('are never stored readable', async () => {
    await askFor(h.newBrowser(), 'stored@example.com');

    const { rows } = await h.db.query(`SELECT * FROM login_codes WHERE email = 'stored@example.com'`);

    expect(JSON.stringify(rows)).not.toContain(h.emailedCode('stored@example.com'));
  });
});

describe('abuse', () => {
  test('one address only gets a few emails an hour, from any number of IPs', async () => {
    const { max } = RATE_LIMITS.emailPerAddress;
    for (let i = 0; i < max; i += 1) {
      await askFor(h.newBrowser(), 'victim@example.com', `198.51.100.${i}`).expect(303);
    }

    await askFor(h.newBrowser(), 'victim@example.com', '198.51.100.99').expect(429);

    expect(h.emails.filter(({ to }) => to === 'victim@example.com')).toHaveLength(max);
  });

  test('waiting an hour between tries still runs into the daily limit', async () => {
    const statuses: number[] = [];
    for (let i = 0; i <= RATE_LIMITS.emailPerAddressDaily.max; i += 1) {
      statuses.push((await askFor(h.newBrowser(), 'slow@example.com', `198.51.100.${i}`)).status);
      await h.db.query(`DELETE FROM rate_limits WHERE key LIKE 'email-address:%'`);
    }

    expect(statuses.slice(0, -1)).not.toContain(429);
    expect(statuses.at(-1)).toBe(429);
  });

  test('one visitor cannot fill the database with unfinished sign-ins', async () => {
    const app = await h.addClient('app');
    const start = () => h.newBrowser().get('/authorize').query(h.authorizeParams(app, h.pkce().params));
    await start().expect(303);
    await h.db.query(`UPDATE rate_limits SET count = $1 WHERE key LIKE 'saved-request-ip:%'`, [RATE_LIMITS.savedRequestPerIp.max]);

    await start().expect(429);
  });

  test('a scripted guessing attack from one IP is blocked', async () => {
    const statuses: number[] = [];
    for (let i = 0; i <= RATE_LIMITS.codePerIp.max; i += 1) {
      const browser = h.newBrowser();
      if (i % MAX_CODE_ATTEMPTS === 0) await askFor(browser, `guess${i}@example.com`, `192.0.2.${i}`);
      else browser.jar.setCookie('login=made-up', '127.0.0.1');
      statuses.push((await enter(browser, '000000', '203.0.113.66')).status);
    }

    expect(statuses.at(-1)).toBe(429);
  });

  test('forms submitted by another site are refused', async () => {
    for (const headers of [{ 'Sec-Fetch-Site': 'cross-site' }, { 'Sec-Fetch-Site': 'same-site' }, { Origin: 'https://evil.example' }, {}]) {
      await h
        .newBrowser()
        .post('/login/email')
        .set(headers)
        .type('form')
        .send({ email: 'x@example.com' })
        .expect(403);
    }
  });

  test('a cookie planted before sign-in is worthless afterwards', async () => {
    const browser = h.newBrowser();
    browser.jar.setCookie('session=planted', '127.0.0.1');

    await h.signIn(browser);

    const { rowCount } = await h.db.query('SELECT 1 FROM sessions WHERE token_hash = $1', ['planted']);
    expect(rowCount).toBe(0);
    expect(browser.jar.getCookie('session', { path: '/' } as never)?.value).not.toBe('planted');
  });
});

test('cleanup removes expired rows and keeps live ones', async () => {
  await askFor(h.newBrowser(), 'keep@example.com');
  await askFor(h.newBrowser(), 'drop@example.com');
  await h.db.query(`UPDATE login_codes SET expires_at = now() - interval '1 second' WHERE email = 'drop@example.com'`);

  await cleanUp(h.db);

  const { rows } = await h.db.query(`SELECT email FROM login_codes WHERE email IN ('keep@example.com', 'drop@example.com')`);
  expect(rows).toEqual([{ email: 'keep@example.com' }]);
});
