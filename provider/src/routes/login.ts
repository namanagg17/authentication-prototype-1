import express, { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { loadRequest } from '../authorize.js';
import { findClient } from '../clients.js';
import type { Context } from '../context.js';
import { recordEvent } from '../events.js';
import { clearCookie, noStore, readCookie, requireSameOrigin, setCookie } from '../http.js';
import { checkLoginCode, findOrCreateUser, LOGIN_CODE_MINUTES, sendLoginCode } from '../login.js';
import { codePage, loginPage } from '../pages.js';
import { consume, ipKey, RATE_LIMITS } from '../rate-limit.js';
import { startSession } from '../sessions.js';

const emailSchema = z.string().trim().toLowerCase().max(254).pipe(z.email());
const TRY_LATER = 'Too many attempts. Please try again later.';

/** Signs the browser in and returns where it should go next. */
export async function completeSignIn(
  { db, issuer }: Context,
  req: Request,
  res: Response,
  userId: string,
  requestId: string | undefined,
): Promise<string> {
  const token = await startSession(
    db,
    userId,
    req.get('user-agent') ?? 'Unknown browser',
    readCookie(req, issuer, 'session'),
  );
  setCookie(res, issuer, 'session', token);
  await recordEvent(db, { type: 'sign_in', userId, ip: req.ip });
  return requestId ? `/authorize/resume?request=${requestId}` : '/account';
}

export function loginRoutes(context: Context): Router {
  const { db, issuer } = context;
  const router = Router();
  const form = express.urlencoded({ extended: false, limit: '8kb' });
  const sameOrigin = requireSameOrigin(issuer);

  router.get('/login', noStore, async (req, res) => {
    const saved = await loadRequest(db, req.query.request);
    const clientId = saved?.params.client_id;
    const client = clientId ? await findClient(db, clientId) : undefined;
    res.send(
      loginPage({
        requestId: saved?.id,
        clientName: client?.name,
        email: saved?.params.login_hint,
      }),
    );
  });

  router.post('/login/email', noStore, sameOrigin, form, async (req, res) => {
    const body = z.object({ email: z.string(), request: z.string().optional() }).safeParse(req.body);
    const requestId = (await loadRequest(db, body.data?.request))?.id;
    const email = emailSchema.safeParse(body.data?.email);
    if (!email.success) {
      res.status(400).send(loginPage({ requestId, email: body.data?.email, error: 'Enter a valid email address.', invalid: true }));
      return;
    }
    // Every limit always counts, and none depends on whether an account exists.
    const allowed = await Promise.all([
      consume(db, RATE_LIMITS.emailPerIp, ipKey(req.ip)),
      consume(db, RATE_LIMITS.emailPerAddress, email.data),
      consume(db, RATE_LIMITS.emailPerAddressDaily, email.data),
    ]);
    if (allowed.includes(false)) {
      res.status(429).send(loginPage({ requestId, email: email.data, error: TRY_LATER }));
      return;
    }
    const browserToken = await sendLoginCode(context, email.data, requestId);
    setCookie(res, issuer, 'login', browserToken, LOGIN_CODE_MINUTES * 60_000);
    res.redirect(303, '/login/code');
  });

  router.get('/login/code', noStore, (req, res) => {
    if (readCookie(req, issuer, 'login')) res.send(codePage());
    else res.redirect(303, '/login');
  });

  router.post('/login/code', noStore, sameOrigin, form, async (req, res) => {
    const browserToken = readCookie(req, issuer, 'login');
    if (!browserToken) {
      res.redirect(303, '/login');
      return;
    }
    if (!(await consume(db, RATE_LIMITS.codePerIp, ipKey(req.ip)))) {
      res.status(429).send(codePage({ error: TRY_LATER }));
      return;
    }
    const code = z.object({ code: z.string().trim() }).safeParse(req.body).data?.code ?? '';
    const result = await checkLoginCode(db, browserToken, code);
    if (result.kind !== 'ok') {
      await recordEvent(db, { type: 'sign_in_failed', ip: req.ip });
      const error =
        result.kind === 'wrong'
          ? "That code isn't right."
          : 'This code has expired or was tried too often. Ask for a new one.';
      res.status(400).send(codePage({ error, invalid: true }));
      return;
    }
    clearCookie(res, issuer, 'login');
    const userId = await findOrCreateUser(db, result.email);
    res.redirect(303, await completeSignIn(context, req, res, userId, result.requestId));
  });

  return router;
}
