import { createHash, randomUUID } from 'node:crypto';
import type { JWK } from 'jose';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { saveClient, type NewClient } from '../../src/clients.js';
import type { Context } from '../../src/context.js';
import { randomToken } from '../../src/crypto.js';
import { createPool, type Database } from '../../src/db.js';
import type { Email } from '../../src/email.js';
import { createKeyStore, generatePrivateJwk } from '../../src/keys.js';
import { runMigrations } from '../../src/migrations.js';

export const ISSUER = 'http://localhost:3000';
export const SAME_ORIGIN = { 'Sec-Fetch-Site': 'same-origin' };

export interface TestDatabase {
  readonly url: string;
  readonly db: Database;
  close(): Promise<void>;
}

/** Every suite gets its own throwaway database, so development data is never touched. */
export async function createTestDatabase(): Promise<TestDatabase> {
  const adminUrl = process.env.DATABASE_URL;
  if (!adminUrl) throw new Error('Set DATABASE_URL to run the integration tests');
  const name = `test_${randomUUID().replaceAll('-', '')}`;
  const admin = createPool(adminUrl);
  await admin.query(`CREATE DATABASE ${name}`);
  const url = Object.assign(new URL(adminUrl), { pathname: `/${name}` }).href;
  await runMigrations(url);
  const db = createPool(url);
  return {
    url,
    db,
    async close() {
      await db.end();
      await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await admin.end();
    },
  };
}

export interface TestClient {
  readonly id: string;
  readonly secret: string;
  readonly redirectUri: string;
}

export type Agent = ReturnType<typeof request.agent>;

export async function createHarness() {
  const database = await createTestDatabase();
  const { db } = database;
  const emails: Email[] = [];
  const privateJwk: JWK = await generatePrivateJwk();
  const context: Context = {
    db,
    issuer: ISSUER,
    // Lets each test pretend to come from its own IP address.
    config: { trustProxyHops: 1 },
    keys: await createKeyStore(db, ISSUER, { keys: [privateJwk] }),
    sendEmail: (email) => {
      emails.push(email);
      return Promise.resolve();
    },
  };
  const app = createApp(context);

  async function addClient(id: string, options: Partial<NewClient> = {}): Promise<TestClient> {
    const redirectUri = `https://${id}.example/callback`;
    const secret = await saveClient(db, {
      id,
      name: `App ${id}`,
      redirectUris: [redirectUri],
      postLogoutRedirectUris: [`https://${id}.example/bye`],
      ...options,
    });
    return { id, secret, redirectUri };
  }

  const newBrowser = (): Agent => request.agent(app);

  function emailedCode(address: string): string {
    const email = emails.findLast(({ to }) => to === address);
    const code = /\d{6}/.exec(email?.subject ?? '')?.[0];
    if (!code) throw new Error(`No code was sent to ${address}`);
    return code;
  }

  async function signIn(
    browser: Agent,
    address = `${randomUUID()}@example.com`,
    requestId?: string,
  ): Promise<{ email: string; next: string }> {
    const ip = `10.${randomUUID().slice(0, 8)}`;
    await browser
      .post('/login/email')
      .set({ ...SAME_ORIGIN, 'X-Forwarded-For': ip })
      .type('form')
      .send({ email: address, ...(requestId ? { request: requestId } : {}) })
      .expect(303);
    const done = await browser
      .post('/login/code')
      .set({ ...SAME_ORIGIN, 'X-Forwarded-For': ip })
      .type('form')
      .send({ code: emailedCode(address) })
      .expect(303);
    return { email: address, next: done.headers.location ?? '' };
  }

  function pkce() {
    const verifier = randomToken();
    return {
      verifier,
      params: {
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
      },
    };
  }

  const authorizeParams = (client: TestClient, extra: Record<string, string> = {}) => ({
    client_id: client.id,
    redirect_uri: client.redirectUri,
    response_type: 'code',
    scope: 'openid profile email',
    state: 'state-1',
    ...extra,
  });

  /** Follows /authorize for a signed-in browser and returns the code. */
  async function getCode(browser: Agent, client: TestClient, extra: Record<string, string> = {}) {
    const { verifier, params } = pkce();
    const res = await browser.get('/authorize').query(authorizeParams(client, { ...params, ...extra }));
    const code = new URL(res.headers.location ?? '', ISSUER).searchParams.get('code');
    if (!code) throw new Error(`No code: ${res.status} ${res.headers.location}`);
    return { code, verifier };
  }

  const postToken = (client: TestClient, body: Record<string, string>) =>
    request(app).post('/token').auth(client.id, client.secret).type('form').send(body);

  const exchange = (client: TestClient, { code, verifier }: { code: string; verifier: string }) =>
    postToken(client, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: client.redirectUri,
      code_verifier: verifier,
    });

  const refresh = (client: TestClient, refreshToken: string, extra: Record<string, string> = {}) =>
    postToken(client, { grant_type: 'refresh_token', refresh_token: refreshToken, ...extra });

  /** Signs in and gets tokens for one app. */
  async function getTokens(client: TestClient, browser = newBrowser()) {
    const { email } = await signIn(browser);
    const res = await exchange(client, await getCode(browser, client)).expect(200);
    return { email, browser, tokens: res.body as Record<string, string> };
  }

  const userInfo = (accessToken: string) =>
    request(app).get('/userinfo').set('Authorization', `Bearer ${accessToken}`);

  return {
    ...context,
    app,
    database,
    emails,
    privateJwk,
    addClient,
    newBrowser,
    emailedCode,
    signIn,
    pkce,
    authorizeParams,
    getCode,
    postToken,
    exchange,
    refresh,
    getTokens,
    userInfo,
    close: () => database.close(),
  };
}

export type Harness = Awaited<ReturnType<typeof createHarness>>;
