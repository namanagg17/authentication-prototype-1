import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { createAuthenticator } from '../support/authenticator.js';
import { createHarness, ISSUER, SAME_ORIGIN, type Agent, type Harness, type TestClient } from '../support/harness.js';

let h: Harness;
let app: TestClient;
beforeAll(async () => {
  h = await createHarness();
  app = await h.addClient('app');
});
afterAll(() => h.close());
beforeEach(() => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
});

type Authenticator = ReturnType<typeof createAuthenticator>;
const post = (browser: Agent, path: string, body: object = {}) => browser.post(path).set(SAME_ORIGIN).send(body);
const postForm = (browser: Agent, path: string, body: object = {}) => post(browser, path).type('form').send(body);

async function addPasskey(browser: Agent, device: Authenticator) {
  const options = await post(browser, '/passkeys/register/options').expect(200);
  return post(browser, '/passkeys/register/verify', { response: device.register(options.body as { challenge: string }) });
}

async function usePasskey(browser: Agent, device: Authenticator, extra: object = {}) {
  const options = await post(browser, '/passkeys/login/options').expect(200);
  return post(browser, '/passkeys/login/verify', { response: device.authenticate(options.body as { challenge: string }), ...extra });
}

describe('passkeys', () => {
  test('can be added, then used to sign in from another browser', async () => {
    const browser = h.newBrowser();
    const { email } = await h.signIn(browser);
    const device = createAuthenticator(ISSUER);
    await addPasskey(browser, device).then((res) => expect(res.status).toBe(200));

    const other = h.newBrowser();
    const res = await usePasskey(other, device);

    expect(res.body).toEqual({ next: '/account' });
    expect((await other.get('/account').expect(200)).text).toContain(email);
  });

  test('continue the sign-in an app started', async () => {
    const browser = h.newBrowser();
    await h.signIn(browser);
    const device = createAuthenticator(ISSUER);
    await addPasskey(browser, device);
    const other = h.newBrowser();
    const start = await other.get('/authorize').query(h.authorizeParams(app, h.pkce().params));
    const requestId = new URL(start.headers.location ?? '', ISSUER).searchParams.get('request');

    const res = await usePasskey(other, device, { request: requestId });

    const done = await other.get((res.body as { next: string }).next);
    expect(done.headers.location).toMatch(/^https:\/\/app\.example\/callback\?code=/);
  });

  test('are refused from another origin, without user verification, or when replayed', async () => {
    const browser = h.newBrowser();
    await h.signIn(browser);
    await addPasskey(browser, createAuthenticator('https://evil.example')).then((res) => expect(res.status).toBe(400));
    await addPasskey(browser, createAuthenticator(ISSUER, { verifiesUser: false })).then((res) => expect(res.status).toBe(400));

    const device = createAuthenticator(ISSUER);
    await addPasskey(browser, device);
    const other = h.newBrowser();
    const options = await post(other, '/passkeys/login/options');
    const cookie = options.headers['set-cookie'] ?? '';
    const response = device.authenticate(options.body as { challenge: string });
    const verify = () =>
      request(h.app).post('/passkeys/login/verify').set({ ...SAME_ORIGIN, Cookie: String(cookie).split(';')[0] ?? '' }).send({ response });
    await verify().expect(200);
    await verify().expect(400);
  });

  test('need a recent sign-in to be added', async () => {
    const browser = h.newBrowser();
    await post(browser, '/passkeys/register/options').expect(403);
    const { email } = await h.signIn(browser);
    await h.db.query(
      `UPDATE sessions SET auth_time = now() - interval '11 minutes' WHERE user_id = (SELECT id FROM users WHERE email = $1)`,
      [email],
    );

    await post(browser, '/passkeys/register/options').expect(403, { error: 'sign_in_again' });
  });

  test("can't be removed by someone else", async () => {
    const owner = h.newBrowser();
    await h.signIn(owner);
    const device = createAuthenticator(ISSUER);
    await addPasskey(owner, device);
    const { id } = device.authenticate({ challenge: 'x' });
    const stranger = h.newBrowser();
    await h.signIn(stranger);

    await postForm(stranger, '/account/passkeys/remove', { id }).expect(303);
    await usePasskey(h.newBrowser(), device).then((res) => expect(res.status).toBe(200));
    await postForm(owner, '/account/passkeys/remove', { id }).expect(303);
    await usePasskey(h.newBrowser(), device).then((res) => expect(res.status).toBe(400));
  });
});

describe('account page', () => {
  test('needs a sign-in and escapes the name', async () => {
    const browser = h.newBrowser();
    await browser.get('/account').expect(303).expect('Location', '/login');
    await h.signIn(browser);
    await postForm(browser, '/account/name', { name: '<img src=x>' }).expect(303);

    const { text } = await browser.get('/account').expect(200);

    expect(text).toContain('&lt;img src=x&gt;');
    expect(text).not.toContain('<img src=x');
  });

  test('explains why an empty name was not saved', async () => {
    const browser = h.newBrowser();
    await h.signIn(browser);

    const { text } = await postForm(browser, '/account/name', { name: '   ' }).expect(400);

    expect(text).toMatch(/<input id="name"[^>]* aria-describedby="error" aria-invalid="true"/);
  });

  test('sign out everywhere ends every browser and every app', async () => {
    const phone = h.newBrowser();
    const { email, browser: laptop, tokens } = await h.getTokens(app);
    await h.signIn(phone, email);

    await postForm(phone, '/account/sessions/end-all').expect(303);

    await laptop.get('/account').expect(303);
    await phone.get('/account').expect(303);
    await h.refresh(app, tokens.refresh_token ?? '').expect(400);
    await h.userInfo(tokens.access_token ?? '').expect(401);
  });

  test("one session can be ended, but not another person's", async () => {
    const { email, browser: laptop, tokens } = await h.getTokens(app);
    const { rows } = await h.db.query<{ id: string }>(
      'SELECT s.id FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = $1',
      [email],
    );
    const id = rows[0]?.id;
    const stranger = h.newBrowser();
    await h.signIn(stranger);
    await postForm(stranger, '/account/sessions/end', { id }).expect(303);
    await laptop.get('/account').expect(200);

    const phone = h.newBrowser();
    await h.signIn(phone, email);
    await postForm(phone, '/account/sessions/end', { id }).expect(303);

    await laptop.get('/account').expect(303);
    await phone.get('/account').expect(200);
    await h.refresh(app, tokens.refresh_token ?? '').expect(400);
  });

  test('deleting the account removes everything about the person', async () => {
    const { email, browser, tokens } = await h.getTokens(app);
    await browser.get('/account/delete').expect(200);

    await postForm(browser, '/account/delete').expect(200);

    await h.userInfo(tokens.access_token ?? '').expect(401);
    await h.refresh(app, tokens.refresh_token ?? '').expect(400);
    await browser.get('/account').expect(303);
    const { rowCount } = await h.db.query('SELECT 1 FROM users WHERE email = $1', [email]);
    expect(rowCount).toBe(0);
  });

  test('deleting needs a recent sign-in and a request from our own page', async () => {
    const browser = h.newBrowser();
    await h.signIn(browser);
    await browser.post('/account/delete').set('Sec-Fetch-Site', 'cross-site').expect(403);
    await h.db.query(`UPDATE sessions SET auth_time = now() - interval '11 minutes'`);

    await postForm(browser, '/account/delete').expect(403);

    await browser.get('/account').expect(200);
  });
});
