import express, { Router, type ErrorRequestHandler, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  decide,
  issueCode,
  loadRequest,
  redirectBack,
  saveRequest,
  SUPPORTED_SCOPES,
  validateRequest,
  type AuthorizationRequest,
  type Validation,
} from '../authorize.js';
import { authenticateClient, findClient, type Client } from '../clients.js';
import type { Context } from '../context.js';
import { recordEvent } from '../events.js';
import { clearCookie, currentSession, noStore, requireSameOrigin } from '../http.js';
import { invalidClient, invalidRequest, OAuthError } from '../oauth-error.js';
import { logoutPage, messagePage } from '../pages.js';
import { consume, ipKey, isBlocked, RATE_LIMITS } from '../rate-limit.js';
import { endSessions } from '../sessions.js';
import { withTransaction } from '../db.js';
import { exchangeCode, readUserInfo, refreshTokens, revokeRefreshToken } from '../tokens.js';

const field = z.string().max(8_000).optional();
const tokenBody = z.object({
  grant_type: field,
  client_id: field,
  client_secret: field,
  code: field,
  redirect_uri: field,
  code_verifier: field,
  refresh_token: field,
  scope: field,
  token: field,
});
type TokenBody = z.output<typeof tokenBody>;

const logoutParams = z.object({
  id_token_hint: field,
  client_id: field,
  post_logout_redirect_uri: field,
  state: field,
});
type LogoutParams = z.output<typeof logoutParams>;
type SavedParams = AuthorizationRequest['params'];

export function discoveryDocument(issuer: string) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/revoke`,
    end_session_endpoint: `${issuer}/logout`,
    scopes_supported: SUPPORTED_SCOPES,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    claims_supported: ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'name', 'email', 'email_verified'],
    code_challenge_methods_supported: ['S256'],
    authorization_response_iss_parameter_supported: true,
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
  };
}

const sendOAuthError: ErrorRequestHandler = (error: unknown, req, res, next) => {
  if (!(error instanceof OAuthError)) {
    next(error);
    return;
  }
  if (error.status === 401) res.set('WWW-Authenticate', 'Basic realm="token"');
  res.status(error.status).json({ error: error.code, error_description: error.description });
};

export function oidcRoutes(context: Context): Router {
  const { db, keys, issuer } = context;
  const router = Router();
  const form = express.urlencoded({ extended: false, limit: '32kb' });

  router.get('/.well-known/openid-configuration', (_req, res) => {
    res.json(discoveryDocument(issuer));
  });
  router.get('/.well-known/jwks.json', async (_req, res) => {
    res.set('Cache-Control', 'public, max-age=300').json(await keys.publicJwks());
  });

  // ── Authorization ────────────────────────────────────────────────────────

  /** Returns undefined, after answering, if this visitor has saved too many requests. */
  async function saveLimited(req: Request, res: Response, params: SavedParams) {
    if (await consume(db, RATE_LIMITS.savedRequestPerIp, ipKey(req.ip))) return saveRequest(db, params);
    res.status(429).send(messagePage('Too many attempts', 'Please try again later.'));
    return undefined;
  }

  async function continueRequest(
    req: Request,
    res: Response,
    validation: Validation,
    saved?: { id: string; askedAt: Date },
  ): Promise<void> {
    if (validation.kind === 'page') {
      res.status(400).send(messagePage('This sign-in link is broken', validation.message));
      return;
    }
    if (validation.kind === 'redirect') {
      res.redirect(303, validation.url);
      return;
    }
    const { request } = validation;
    const back = (result: Record<string, string>) => {
      res.redirect(303, redirectBack(issuer, request.redirectUri, request.params.state, result));
    };
    const decision = decide(request, await currentSession(context, req), saved?.askedAt);
    if (decision.kind === 'error') {
      back({ error: decision.error, error_description: decision.description });
    } else if (decision.kind === 'issue_code') {
      back({ code: await issueCode(db, request, decision.session) });
      if (saved) await db.query('DELETE FROM authorization_requests WHERE id = $1', [saved.id]);
    } else {
      const id = saved?.id ?? (await saveLimited(req, res, request.params));
      if (id) res.redirect(303, `/login?request=${id}`);
    }
  }

  router.get('/authorize', noStore, async (req, res) => {
    await continueRequest(req, res, await validateRequest(context, req.query));
  });

  router.post('/authorize', noStore, form, async (req, res) => {
    const validation = await validateRequest(context, req.body);
    if (validation.kind !== 'ok') {
      await continueRequest(req, res, validation);
      return;
    }
    // Browsers hold back our cookie on a POST from another site. After this
    // redirect it is an ordinary visit, and the cookie comes along.
    const id = await saveLimited(req, res, validation.request.params);
    if (id) res.redirect(303, `/authorize/resume?request=${id}`);
  });

  router.get('/authorize/resume', noStore, async (req, res) => {
    const saved = await loadRequest(db, req.query.request);
    if (!saved) {
      res.status(400).send(messagePage('This sign-in has expired', 'Go back to the app and try again.'));
      return;
    }
    await continueRequest(req, res, await validateRequest(context, saved.params), saved);
  });

  // ── Token endpoints, called by app servers ───────────────────────────────

  async function readClientRequest(req: Request): Promise<{ body: TokenBody; client: Client }> {
    const parsed = tokenBody.safeParse(req.body ?? {});
    if (!parsed.success) throw invalidRequest('Send each parameter once, as a form');
    const visitor = ipKey(req.ip);
    if (await isBlocked(db, RATE_LIMITS.clientFailurePerIp, visitor)) {
      throw new OAuthError('temporarily_unavailable', 'Too many failed attempts', 429);
    }
    try {
      const client = await authenticateClient(db, req.get('authorization'), parsed.data);
      return { body: parsed.data, client };
    } catch (error) {
      if (error instanceof OAuthError && error.code === invalidClient().code) {
        await consume(db, RATE_LIMITS.clientFailurePerIp, visitor);
        await recordEvent(db, { type: 'client_auth_failed', ip: req.ip });
      }
      throw error;
    }
  }

  router.post('/token', noStore, form, async (req, res) => {
    const { body, client } = await readClientRequest(req);
    if (body.grant_type === 'authorization_code') {
      if (!body.code || !body.redirect_uri) throw invalidRequest('code or redirect_uri is missing');
      res.json(
        await exchangeCode(context, client, {
          code: body.code,
          redirectUri: body.redirect_uri,
          codeVerifier: body.code_verifier,
          ip: req.ip,
        }),
      );
    } else if (body.grant_type === 'refresh_token') {
      if (!body.refresh_token) throw invalidRequest('refresh_token is missing');
      res.json(
        await refreshTokens(context, client, {
          refreshToken: body.refresh_token,
          scope: body.scope,
          ip: req.ip,
        }),
      );
    } else if (!body.grant_type) {
      throw invalidRequest('grant_type is missing');
    } else {
      throw new OAuthError('unsupported_grant_type', 'Use authorization_code or refresh_token');
    }
  });

  router.post('/revoke', noStore, form, async (req, res) => {
    const { body, client } = await readClientRequest(req);
    if (!body.token) throw invalidRequest('token is missing');
    await revokeRefreshToken(db, client, body.token);
    res.status(200).end();
  });

  async function userInfo(req: Request, res: Response): Promise<void> {
    const fromHeader = /^Bearer +(\S+)$/i.exec(req.get('authorization') ?? '')?.[1];
    const fromBody = z.object({ access_token: z.string() }).safeParse(req.body).data?.access_token;
    const token = fromHeader ?? fromBody;
    if (!token) {
      res.status(401).set('WWW-Authenticate', 'Bearer').end();
      return;
    }
    if (fromHeader && fromBody) throw invalidRequest('Send the access token once');
    const claims = await readUserInfo(context, token);
    if (!claims) {
      res
        .status(401)
        .set('WWW-Authenticate', 'Bearer error="invalid_token"')
        .json({ error: 'invalid_token', error_description: 'The access token is not valid' });
      return;
    }
    res.json(claims);
  }
  router.get('/userinfo', noStore, userInfo);
  router.post('/userinfo', noStore, form, userInfo);

  // ── Logout ───────────────────────────────────────────────────────────────

  async function findLogoutTarget(params: LogoutParams): Promise<string | undefined> {
    const hint = params.id_token_hint
      ? await keys.verify('JWT', params.id_token_hint, { allowExpired: true }).catch(() => undefined)
      : undefined;
    const clientId = typeof hint?.aud === 'string' ? hint.aud : params.client_id;
    if (!clientId || (params.client_id && params.client_id !== clientId)) return undefined;
    const client = await findClient(db, clientId);
    const uri = params.post_logout_redirect_uri;
    if (!uri || !client?.postLogoutRedirectUris.includes(uri)) return undefined;
    const url = new URL(uri);
    if (params.state !== undefined) url.searchParams.set('state', params.state);
    return url.href;
  }

  async function finishLogout(res: Response, params: LogoutParams): Promise<void> {
    const target = await findLogoutTarget(params);
    if (target) res.redirect(303, target);
    else res.send(messagePage("You're signed out", 'You can close this page.'));
  }

  async function askLogout(req: Request, res: Response, input: unknown): Promise<void> {
    const params = logoutParams.safeParse(input ?? {}).data ?? {};
    // Cookies don't arrive on a POST from another site, so always ask in that case.
    if (req.method === 'POST' || (await currentSession(context, req))) res.send(logoutPage(params));
    else await finishLogout(res, params);
  }
  router.get('/logout', noStore, (req, res) => askLogout(req, res, req.query));
  router.post('/logout', noStore, form, (req, res) => askLogout(req, res, req.body));

  router.post('/logout/confirm', noStore, requireSameOrigin(issuer), form, async (req, res) => {
    const session = await currentSession(context, req);
    if (session) {
      await withTransaction(db, (tx) => endSessions(tx, { sessionId: session.id }, 'signed_out'));
      await recordEvent(db, { type: 'sign_out', userId: session.userId, ip: req.ip });
    }
    clearCookie(res, issuer, 'session');
    await finishLogout(res, logoutParams.safeParse(req.body ?? {}).data ?? {});
  });

  router.use(sendOAuthError);
  return router;
}
