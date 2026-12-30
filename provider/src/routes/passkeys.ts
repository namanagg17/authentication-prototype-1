import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import express, { Router, type RequestHandler } from 'express';
import { z } from 'zod';
import { loadRequest } from '../authorize.js';
import type { Context } from '../context.js';
import { recordEvent } from '../events.js';
import {
  clearCookie,
  currentSession,
  isRecentSignIn,
  noStore,
  readCookie,
  requireSameOrigin,
  setCookie,
} from '../http.js';
import {
  CHALLENGE_MINUTES,
  finishAuthentication,
  finishRegistration,
  startAuthentication,
  startRegistration,
} from '../passkeys.js';
import { consume, ipKey, RATE_LIMITS } from '../rate-limit.js';
import { completeSignIn } from './login.js';

const CHALLENGE_MS = CHALLENGE_MINUTES * 60_000;
// The library checks everything inside the response; we only need its shape.
const responseBody = z.object({
  response: z.looseObject({ id: z.string().max(2_000), response: z.looseObject({}) }),
  request: z.string().optional(),
});

export function passkeyRoutes(context: Context): Router {
  const { db, issuer } = context;
  const router = Router();
  const limit: RequestHandler = async (req, res, next) => {
    if (await consume(db, RATE_LIMITS.passkeyPerIp, ipKey(req.ip))) next();
    else res.status(429).json({ error: 'too_many_attempts' });
  };
  router.use('/passkeys', noStore, requireSameOrigin(issuer), express.json({ limit: '64kb' }), limit);

  router.post('/passkeys/login/options', async (_req, res) => {
    const { options, browserToken } = await startAuthentication(context);
    setCookie(res, issuer, 'passkey', browserToken, CHALLENGE_MS);
    res.json(options);
  });

  router.post('/passkeys/login/verify', async (req, res) => {
    const body = responseBody.safeParse(req.body);
    const browserToken = readCookie(req, issuer, 'passkey');
    clearCookie(res, issuer, 'passkey');
    const userId =
      body.success && browserToken
        ? await finishAuthentication(
            context,
            browserToken,
            body.data.response as unknown as AuthenticationResponseJSON,
          )
        : undefined;
    if (!userId) {
      await recordEvent(db, { type: 'sign_in_failed', ip: req.ip });
      res.status(400).json({ error: 'passkey_not_accepted' });
      return;
    }
    const requestId = (await loadRequest(db, body.data?.request))?.id;
    res.json({ next: await completeSignIn(context, req, res, userId, requestId) });
  });

  // Adding a passkey gives permanent access, so an unattended browser isn't enough.
  router.use('/passkeys/register', async (req, res, next) => {
    const session = await currentSession(context, req);
    if (session && isRecentSignIn(session)) next();
    else res.status(403).json({ error: 'sign_in_again' });
  });

  router.post('/passkeys/register/options', async (req, res) => {
    const session = await currentSession(context, req);
    if (!session) throw new Error('Session ended');
    const { options, browserToken } = await startRegistration(context, session);
    setCookie(res, issuer, 'passkey', browserToken, CHALLENGE_MS);
    res.json(options);
  });

  router.post('/passkeys/register/verify', async (req, res) => {
    const session = await currentSession(context, req);
    const body = responseBody.safeParse(req.body);
    const browserToken = readCookie(req, issuer, 'passkey');
    clearCookie(res, issuer, 'passkey');
    const added =
      session &&
      body.success &&
      browserToken &&
      (await finishRegistration(
        context,
        session,
        browserToken,
        body.data.response as unknown as RegistrationResponseJSON,
      ));
    if (!added) {
      res.status(400).json({ error: 'passkey_not_accepted' });
      return;
    }
    await recordEvent(db, { type: 'passkey_added', userId: session.userId, ip: req.ip });
    res.json({ next: '/account' });
  });

  return router;
}
