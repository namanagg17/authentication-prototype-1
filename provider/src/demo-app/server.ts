/**
 * A small app that signs people in through the provider. Deployed twice under two
 * client IDs, it shows single sign-on. Sessions live in memory: it's only a demo.
 */
import { createHash } from 'node:crypto';
import express, { type Request, type Response } from 'express';
import helmet from 'helmet';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';
import { parseEnv } from '../config.js';
import { randomToken, safeEqual } from '../crypto.js';
import { html } from '../html.js';

const MAX_STORED = 10_000;
const PENDING_MS = 10 * 60_000;
const SESSION_MS = 24 * 3_600_000;

const env = parseEnv(
  z.object({
    ISSUER: z.url(),
    CLIENT_ID: z.string().min(1),
    CLIENT_SECRET: z.string().min(1),
    APP_NAME: z.string().min(1),
    APP_URL: z.url(),
    OTHER_APP_URL: z.url(),
    PORT: z.coerce.number().int(),
  }),
  process.env,
);
const callbackUrl = `${env.APP_URL}/callback`;
const jwks = createRemoteJWKSet(new URL(`${env.ISSUER}/.well-known/jwks.json`));

const tokenSchema = z.object({
  access_token: z.string(),
  expires_in: z.number(),
  id_token: z.string().optional(),
  refresh_token: z.string().optional(),
});
type Tokens = z.output<typeof tokenSchema>;

interface Pending {
  readonly state: string;
  readonly nonce: string;
  readonly verifier: string;
}
interface AppSession {
  readonly name: string;
  readonly email: string;
  readonly idToken: string;
  readonly refreshToken: string;
  readonly renewAt: number;
}

/** Keeps the newest entries only, so visitors can't fill up the memory. */
class ExpiringMap<T> {
  readonly #items = new Map<string, { value: T; expiresAt: number }>();
  constructor(readonly lifetimeMs: number) {}
  get(key: string | undefined): T | undefined {
    const item = key ? this.#items.get(key) : undefined;
    return item && item.expiresAt > Date.now() ? item.value : undefined;
  }
  set(key: string, value: T): void {
    this.#items.delete(key);
    this.#items.set(key, { value, expiresAt: Date.now() + this.lifetimeMs });
    const oldest = this.#items.keys().next().value;
    if (this.#items.size > MAX_STORED && oldest) this.#items.delete(oldest);
  }
  delete(key: string | undefined): void {
    if (key) this.#items.delete(key);
  }
}
const pending = new ExpiringMap<Pending>(PENDING_MS);
const sessions = new ExpiringMap<AppSession>(SESSION_MS);

// Named after the client: on localhost, all ports share one set of cookies.
const cookieName = `${env.CLIENT_ID}-id`;
const readId = (req: Request) =>
  req.headers.cookie
    ?.split('; ')
    .find((part) => part.startsWith(`${cookieName}=`))
    ?.slice(cookieName.length + 1);

function setId(res: Response, id: string): void {
  res.cookie(cookieName, id, {
    httpOnly: true,
    sameSite: 'lax',
    secure: env.APP_URL.startsWith('https:'),
    maxAge: SESSION_MS,
  });
}

async function requestTokens(body: Record<string, string>): Promise<Tokens | undefined> {
  const response = await fetch(`${env.ISSUER}/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${encodeURIComponent(env.CLIENT_ID)}:${encodeURIComponent(env.CLIENT_SECRET)}`).toString('base64')}`,
    },
    body: new URLSearchParams(body),
  });
  return response.ok ? tokenSchema.parse(await response.json()) : undefined;
}

// Requests that arrive together share one refresh, instead of racing each other.
const renewals = new Map<string, Promise<void>>();

async function renew(id: string, session: AppSession): Promise<void> {
  const tokens = await requestTokens({ grant_type: 'refresh_token', refresh_token: session.refreshToken });
  if (!tokens) {
    sessions.delete(id);
    return;
  }
  sessions.set(id, {
    ...session,
    refreshToken: tokens.refresh_token ?? session.refreshToken,
    renewAt: Date.now() + tokens.expires_in * 1000,
  });
}

/** Asks the provider for new tokens when the old ones expire. If it says no, so do we. */
async function currentSession(id: string | undefined): Promise<AppSession | undefined> {
  const session = sessions.get(id);
  if (!id || !session || session.renewAt > Date.now()) return session;
  const running = renewals.get(id) ?? renew(id, session).finally(() => renewals.delete(id));
  renewals.set(id, running);
  await running;
  return sessions.get(id);
}

function page(body: ReturnType<typeof html>): string {
  return html`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${env.APP_NAME}</title>
<link rel="icon" href="/icon.svg"><link rel="stylesheet" href="/style.css"></head><body><main><h1>${env.APP_NAME}</h1>${body}</main></body></html>`.value;
}

const app = express();
app.use(
  helmet({
    referrerPolicy: { policy: 'same-origin' },
    contentSecurityPolicy: { directives: { formAction: null, upgradeInsecureRequests: null } },
  }),
);
app.get('/style.css', (_req, res) => {
  res.sendFile('style.css', { root: 'public' });
});

app.get('/icon.svg', (_req, res) => {
  res.sendFile('icon.svg', { root: 'public' });
});

app.get('/', async (req, res) => {
  const session = await currentSession(readId(req));
  res.set('Cache-Control', 'no-store').send(
    page(
      session
        ? html`<p>Hello, <strong>${session.name}</strong>. You're signed in as ${session.email}.</p>
<p>Now open <a href="${env.OTHER_APP_URL}">the other app</a> and sign in there. It won't ask for a code.</p>
<form method="post" action="/logout"><button class="secondary">Sign out</button></form>`
        : html`<p>This demo app never sees how you sign in. It sends you to <a href="${env.ISSUER}">the provider</a> and gets back a signed ID token.</p>
<p><a class="button" href="/login">Sign in</a></p>`,
    ),
  );
});

app.get('/login', (_req, res) => {
  const id = randomToken();
  const attempt = { state: randomToken(), nonce: randomToken(), verifier: randomToken() };
  pending.set(id, attempt);
  setId(res, id);
  const url = new URL(`${env.ISSUER}/authorize`);
  url.search = new URLSearchParams({
    client_id: env.CLIENT_ID,
    redirect_uri: callbackUrl,
    response_type: 'code',
    scope: 'openid profile email',
    state: attempt.state,
    nonce: attempt.nonce,
    code_challenge: createHash('sha256').update(attempt.verifier).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();
  res.redirect(303, url.href);
});

async function finishSignIn(req: Request): Promise<AppSession | undefined> {
  const id = readId(req);
  const attempt = pending.get(id);
  pending.delete(id);
  const query = z.object({ code: z.string(), state: z.string(), iss: z.string() }).safeParse(req.query);
  if (!attempt || !query.success) return undefined;
  if (!safeEqual(query.data.state, attempt.state) || query.data.iss !== env.ISSUER) return undefined;

  const tokens = await requestTokens({
    grant_type: 'authorization_code',
    code: query.data.code,
    redirect_uri: callbackUrl,
    code_verifier: attempt.verifier,
  });
  if (!tokens?.id_token || !tokens.refresh_token) return undefined;
  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer: env.ISSUER,
    audience: env.CLIENT_ID,
    algorithms: ['RS256'],
    typ: 'JWT',
  });
  if (payload.nonce !== attempt.nonce) return undefined;

  const response = await fetch(`${env.ISSUER}/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  const user = z.object({ sub: z.string(), name: z.string(), email: z.string() }).parse(await response.json());
  if (user.sub !== payload.sub) return undefined;
  return {
    name: user.name,
    email: user.email,
    idToken: tokens.id_token,
    refreshToken: tokens.refresh_token,
    renewAt: Date.now() + tokens.expires_in * 1000,
  };
}

app.get('/callback', async (req, res) => {
  const session = await finishSignIn(req).catch((error: unknown) => {
    console.error('Sign-in failed:', error instanceof Error ? error.message : error);
    return undefined;
  });
  if (!session) {
    res.status(400).send(page(html`<p class="error">Sign-in didn't finish.</p><p><a href="/login">Try again</a></p>`));
    return;
  }
  const id = randomToken();
  sessions.set(id, session);
  setId(res, id);
  res.redirect(303, '/');
});

app.post('/logout', (req, res) => {
  const session = sessions.get(readId(req));
  sessions.delete(readId(req));
  const url = new URL(`${env.ISSUER}/logout`);
  url.search = new URLSearchParams({
    client_id: env.CLIENT_ID,
    post_logout_redirect_uri: `${env.APP_URL}/`,
    ...(session ? { id_token_hint: session.idToken } : {}),
  }).toString();
  res.redirect(303, url.href);
});

const server = app.listen(env.PORT, (error) => {
  if (error) throw error;
  console.log(`${env.APP_NAME} on port ${env.PORT}`);
});
process.once('SIGTERM', () => server.close());
