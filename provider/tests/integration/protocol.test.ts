import { createHmac } from 'node:crypto';
import { createLocalJWKSet, decodeJwt, exportSPKI, importJWK, jwtVerify, type JWK } from 'jose';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { sha256 } from '../../src/crypto.js';
import { activateNextKey, createKeyStore, generatePrivateJwk } from '../../src/keys.js';
import { createHarness, ISSUER, SAME_ORIGIN, type Harness, type TestClient } from '../support/harness.js';

let h: Harness;
let a: TestClient;
let b: TestClient;
let noPkce: TestClient;

beforeAll(async () => {
  h = await createHarness();
  a = await h.addClient('a');
  b = await h.addClient('b');
  noPkce = await h.addClient('no-pkce', { requirePkce: false });
});
afterAll(() => h.close());
beforeEach(() => {
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
});

type Json = Record<string, string>;
const location = (res: { headers: Record<string, string> }) => new URL(res.headers.location ?? '', ISSUER);

async function signedInBrowser() {
  const browser = h.newBrowser();
  await h.signIn(browser);
  return browser;
}

describe('discovery', () => {
  test('describes the endpoints under the issuer', async () => {
    const res = await request(h.app).get('/.well-known/openid-configuration').expect(200);

    expect(res.body).toMatchObject({ issuer: ISSUER, token_endpoint: `${ISSUER}/token`, request_uri_parameter_supported: false });
  });

  test('publishes public keys only', async () => {
    const res = await request(h.app).get('/.well-known/jwks.json').expect(200);

    const { keys } = res.body as { keys: JWK[] };
    expect(keys).toHaveLength(1);
    expect(Object.keys(keys[0] ?? {}).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
  });
});

describe('/authorize', () => {
  test('never redirects to an address that is not registered exactly', async () => {
    for (const redirect_uri of [`${a.redirectUri}/`, `${a.redirectUri}?x=1`, 'https://evil.example/', a.redirectUri.toUpperCase()]) {
      const res = await request(h.app).get('/authorize').query({ ...h.authorizeParams(a), redirect_uri });
      expect(res.status).toBe(400);
      expect(res.headers.location).toBeUndefined();
    }
  });

  test.each([
    ['no response_type', { response_type: '' }, 'invalid_request'],
    ['the implicit flow', { response_type: 'id_token' }, 'unsupported_response_type'],
    ['no openid scope', { scope: 'email' }, 'invalid_scope'],
    ['prompt=none with another prompt', { prompt: 'none login' }, 'invalid_request'],
    ['a request object', { request: 'eyJ' }, 'request_not_supported'],
    ['missing PKCE', {}, 'invalid_request'],
    ['PKCE without a method', { code_challenge: 'x'.repeat(43) }, 'invalid_request'],
    ['PKCE plain', { code_challenge: 'x'.repeat(43), code_challenge_method: 'plain' }, 'invalid_request'],
    ['a forged id_token_hint', { ...{ code_challenge: 'x'.repeat(43), code_challenge_method: 'S256' }, id_token_hint: 'a.b.c' }, 'invalid_request'],
  ])('returns an error to the app for %s', async (_case, extra, error) => {
    const res = await request(h.app).get('/authorize').query(h.authorizeParams(a, extra)).expect(303);

    const url = location(res);
    expect(url.origin + url.pathname).toBe(a.redirectUri);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({ error, state: 'state-1', iss: ISSUER });
  });

  test('rejects a repeated parameter', async () => {
    const query = new URLSearchParams(h.authorizeParams(a, h.pkce().params));
    query.append('nonce', '1');
    query.append('nonce', '2');

    const res = await request(h.app).get(`/authorize?${query}`).expect(303);

    expect(location(res).searchParams.get('error')).toBe('invalid_request');
  });

  test('prompt=none returns login_required instead of showing a page', async () => {
    const res = await request(h.app).get('/authorize').query(h.authorizeParams(a, { ...h.pkce().params, prompt: 'none' }));

    expect(location(res).searchParams.get('error')).toBe('login_required');
  });

  test.each([
    ['prompt=login', { prompt: 'login' }],
    ['max_age=0', { max_age: '0' }],
  ])('%s asks a signed-in user again, once', async (_case, extra) => {
    const browser = h.newBrowser();
    const { email } = await h.signIn(browser);
    await h.db.query(`UPDATE sessions SET auth_time = now() - interval '1 hour'`);

    const res = await browser.get('/authorize').query(h.authorizeParams(a, { ...h.pkce().params, ...extra }));
    expect(location(res).pathname).toBe('/login');
    const requestId = location(res).searchParams.get('request') ?? '';
    // Skipping the login page must not work.
    const skipped = await browser.get(`/authorize/resume?request=${requestId}`);
    expect(location(skipped).pathname).toBe('/login');

    const { next } = await h.signIn(browser, email, requestId);
    expect(location(await browser.get(next)).searchParams.get('code')).toBeTruthy();
  });

  test('an id_token_hint for someone else asks for sign-in, then refuses the wrong user', async () => {
    const { tokens } = await h.getTokens(a);
    const browser = await signedInBrowser();
    const params = h.authorizeParams(a, { ...h.pkce().params, id_token_hint: tokens.id_token ?? '' });

    const quiet = await browser.get('/authorize').query({ ...params, prompt: 'none' });
    expect(location(quiet).searchParams.get('error')).toBe('login_required');
    const asked = await browser.get('/authorize').query(params);
    const { next } = await h.signIn(browser, undefined, location(asked).searchParams.get('request') ?? '');
    expect(location(await browser.get(next)).searchParams.get('error')).toBe('login_required');
  });

  test('an access token cannot stand in for an ID token', async () => {
    const { browser, tokens } = await h.getTokens(a);
    const params = h.authorizeParams(a, { ...h.pkce().params, id_token_hint: tokens.access_token ?? '' });

    const res = await browser.get('/authorize').query(params);

    expect(location(res).searchParams.get('error')).toBe('invalid_request');
  });

  test('accepts POST and finishes after a normal page load', async () => {
    const browser = await signedInBrowser();

    const res = await browser.post('/authorize').type('form').send(h.authorizeParams(a, h.pkce().params)).expect(303);

    expect(location(res).pathname).toBe('/authorize/resume');
    expect(location(await browser.get(res.headers.location ?? '')).searchParams.get('code')).toBeTruthy();
  });
});

describe('/token', () => {
  test('returns a verifiable ID token with the nonce', async () => {
    const browser = await signedInBrowser();
    const code = await h.getCode(browser, a, { nonce: 'n-123' });

    const body = (await h.exchange(a, code).expect(200)).body as Json;

    const { payload } = await jwtVerify(body.id_token ?? '', createLocalJWKSet(await h.keys.publicJwks()), { issuer: ISSUER, audience: a.id });
    expect(payload).toMatchObject({ nonce: 'n-123', auth_time: expect.any(Number) as number });
    expect(decodeJwt(body.access_token ?? '').sub).toBe(payload.sub);
    const info = (await h.userInfo(body.access_token ?? '').expect(200)).body as Json;
    expect(info).toMatchObject({ sub: payload.sub, email_verified: true });
  });

  test('signing in to app A also signs you in to app B', async () => {
    const { browser, tokens } = await h.getTokens(a);

    const other = (await h.exchange(b, await h.getCode(browser, b, { prompt: 'none' })).expect(200)).body as Json;

    expect(decodeJwt(other.id_token ?? '').sub).toBe(decodeJwt(tokens.id_token ?? '').sub);
    expect(decodeJwt(other.id_token ?? '').aud).toBe('b');
  });

  test('accepts the secret in the form, but not in two places', async () => {
    const browser = await signedInBrowser();
    const { code, verifier } = await h.getCode(browser, a);
    const body = { grant_type: 'authorization_code', code, redirect_uri: a.redirectUri, code_verifier: verifier, client_id: a.id, client_secret: a.secret };

    const both = await request(h.app).post('/token').auth(a.id, a.secret).type('form').send(body).expect(400);
    expect((both.body as Json).error).toBe('invalid_request');
    await request(h.app).post('/token').type('form').send(body).expect(200);
  });

  test('rejects a wrong secret and an unknown app the same way', async () => {
    const wrong = await h.postToken({ ...a, secret: 'nope' }, { grant_type: 'refresh_token' }).expect(401);
    const unknown = await h.postToken({ ...a, id: 'ghost' }, { grant_type: 'refresh_token' }).expect(401);

    expect(wrong.body).toEqual(unknown.body);
    expect(wrong.headers['www-authenticate']).toMatch(/^Basic/);
  });

  test('using a login code twice revokes the tokens from its first use', async () => {
    const browser = await signedInBrowser();
    const code = await h.getCode(browser, a);
    const first = (await h.exchange(a, code).expect(200)).body as Json;

    const second = await h.exchange(a, code).expect(400);

    expect((second.body as Json).error).toBe('invalid_grant');
    await h.refresh(a, first.refresh_token ?? '').expect(400);
    await h.userInfo(first.access_token ?? '').expect(401);
  });

  test('two simultaneous exchanges of one code never both succeed', async () => {
    const browser = await signedInBrowser();
    const code = await h.getCode(browser, a);

    const results = await Promise.all([h.exchange(a, code).then((r) => r.status), h.exchange(a, code).then((r) => r.status)]);

    expect(results.sort()).toEqual([200, 400]);
  });

  test("rejects another app's code, a wrong verifier, a missing verifier and an expired code", async () => {
    const browser = await signedInBrowser();
    const code = await h.getCode(browser, a);
    await h.exchange(b, code).expect(400);
    await h.exchange(a, { ...code, verifier: 'x'.repeat(43) }).expect(400);
    await h.postToken(a, { grant_type: 'authorization_code', code: code.code, redirect_uri: a.redirectUri }).expect(400);
    await h.exchange({ ...a, redirectUri: 'https://a.example/other' }, code).expect(400);
    await h.db.query('UPDATE auth_codes SET expires_at = now() WHERE code_hash = $1', [sha256(code.code)]);
    await h.exchange(a, code).expect(400);
  });

  test('refuses a verifier when the sign-in had no challenge (PKCE downgrade)', async () => {
    const browser = await signedInBrowser();
    const res = await browser.get('/authorize').query(h.authorizeParams(noPkce)).expect(303);
    const code = location(res).searchParams.get('code') ?? '';
    const body = { grant_type: 'authorization_code', code, redirect_uri: noPkce.redirectUri };

    await h.postToken(noPkce, { ...body, code_verifier: 'x'.repeat(43) }).expect(400);
    await h.postToken(noPkce, body).expect(200);
  });
});

describe('/userinfo', () => {
  test('only returns what the scope allows, by GET or POST', async () => {
    const browser = await signedInBrowser();
    const body = (await h.exchange(a, await h.getCode(browser, a, { scope: 'openid' })).expect(200)).body as Json;

    const get = await h.userInfo(body.access_token ?? '').expect(200);
    const post = await request(h.app).post('/userinfo').type('form').send({ access_token: body.access_token }).expect(200);

    expect(Object.keys(get.body as Json)).toEqual(['sub']);
    expect(post.body).toEqual(get.body);
  });

  test('rejects unsigned tokens, wrong algorithms and ID tokens', async () => {
    const { tokens } = await h.getTokens(a);
    const [, payload = ''] = (tokens.access_token ?? '').split('.');
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const { kid } = h.privateJwk;
    const unsigned = `${encode({ alg: 'none', typ: 'at+jwt' })}.${payload}.`;
    // The classic trick: sign with HMAC, using the public key as the secret.
    const input = `${encode({ alg: 'HS256', typ: 'at+jwt', kid })}.${payload}`;
    const { keys } = await h.keys.publicJwks();
    const pem = await exportSPKI((await importJWK(keys[0] as JWK, 'RS256', { extractable: true })) as CryptoKey);
    const confused = `${input}.${createHmac('sha256', pem).update(input).digest('base64url')}`;

    for (const token of [unsigned, confused, tokens.id_token ?? '', 'garbage']) {
      await h.userInfo(token).expect(401);
    }
    await h.userInfo(tokens.access_token ?? '').expect(200);
  });
});

describe('/logout', () => {
  const confirm = (browser: ReturnType<Harness['newBrowser']>, fields: Json) =>
    browser.post('/logout/confirm').set(SAME_ORIGIN).type('form').send(fields);

  test('asks first, then ends the session and the access apps got from it', async () => {
    const { browser, tokens } = await h.getTokens(a);
    const fields = { id_token_hint: tokens.id_token ?? '', post_logout_redirect_uri: 'https://a.example/bye', state: 's' };

    const asked = await browser.get('/logout').query(fields).expect(200);
    expect(asked.text).toContain('Sign out?');
    await h.userInfo(tokens.access_token ?? '').expect(200);
    await confirm(browser, fields).expect(303).expect('Location', 'https://a.example/bye?state=s');

    await h.userInfo(tokens.access_token ?? '').expect(401);
    await h.refresh(a, tokens.refresh_token ?? '').expect(400);
    const quiet = await browser.get('/authorize').query(h.authorizeParams(a, { ...h.pkce().params, prompt: 'none' }));
    expect(location(quiet).searchParams.get('error')).toBe('login_required');
  });

  test('another site cannot sign a user out, and unknown addresses are not followed', async () => {
    const browser = await signedInBrowser();
    await browser.post('/logout/confirm').set('Sec-Fetch-Site', 'cross-site').expect(403);

    const res = await confirm(browser, { client_id: 'a', post_logout_redirect_uri: 'https://evil.example/' });

    expect(res.status).toBe(200);
    expect(res.headers.location).toBeUndefined();
  });
});

test('rotating the signing key keeps old tokens valid and signs new ones with the new key', async () => {
  const { tokens } = await h.getTokens(a);
  const newKey = await generatePrivateJwk();
  const keys = await createKeyStore(h.db, ISSUER, { keys: [h.privateJwk, newKey] });
  expect((await keys.publicJwks()).keys).toHaveLength(2);

  await activateNextKey(h.db);

  await expect(keys.verify('at+jwt', tokens.access_token ?? '')).resolves.toBeTruthy();
  const fresh = await keys.sign('JWT', {}, 60);
  expect(JSON.parse(Buffer.from(fresh.split('.')[0] ?? '', 'base64url').toString())).toMatchObject({ kid: newKey.kid });
  // The database refuses to have two active keys, and a retired key isn't revived by a restart.
  await createKeyStore(h.db, ISSUER, { keys: [h.privateJwk, newKey] });
  const { rows } = await h.db.query(`SELECT kid FROM signing_keys WHERE status = 'active'`);
  expect(rows).toEqual([{ kid: newKey.kid }]);
});
