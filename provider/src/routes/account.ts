import express, { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { accountPage, deleteAccountPage, type AccountData } from '../account-pages.js';
import type { Context } from '../context.js';
import { withTransaction } from '../db.js';
import { recordEvent } from '../events.js';
import { clearCookie, currentSession, isRecentSignIn, noStore, requireSameOrigin } from '../http.js';
import { messagePage } from '../pages.js';
import { endSessions, type Session } from '../sessions.js';

const displayName = z.string().trim().min(1).max(80);

export function accountRoutes(context: Context): Router {
  const { db, issuer } = context;
  const router = Router();
  router.use('/account', noStore);

  async function requireSession(req: Request, res: Response): Promise<Session | undefined> {
    const session = await currentSession(context, req);
    if (!session) res.redirect(303, '/login');
    return session;
  }

  async function renderAccount(session: Session, nameError?: string): Promise<string> {
    const [sessions, passkeys] = await Promise.all([
      db.query<AccountData['sessions'][number]>(
        `SELECT id, user_agent AS "userAgent", auth_time AS "authTime" FROM sessions
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY auth_time DESC`,
        [session.userId],
      ),
      db.query<AccountData['passkeys'][number]>(
        `SELECT credential_id AS id, created_at AS "createdAt", last_used_at AS "lastUsedAt"
         FROM passkeys WHERE user_id = $1 ORDER BY created_at`,
        [session.userId],
      ),
    ]);
    return accountPage({ session, sessions: sessions.rows, passkeys: passkeys.rows, nameError });
  }

  router.get('/account', async (req, res) => {
    const session = await requireSession(req, res);
    if (session) res.send(await renderAccount(session));
  });

  router.get('/account/delete', async (req, res) => {
    const session = await requireSession(req, res);
    if (session) res.send(deleteAccountPage(session.email));
  });

  router.use('/account', requireSameOrigin(issuer), express.urlencoded({ extended: false, limit: '8kb' }));

  router.post('/account/name', async (req, res) => {
    const session = await requireSession(req, res);
    if (!session) return;
    const name = displayName.safeParse((req.body as { name?: unknown } | undefined)?.name);
    if (!name.success) {
      res.status(400).send(await renderAccount(session, 'Enter a name of 1 to 80 characters.'));
      return;
    }
    await db.query('UPDATE users SET display_name = $2 WHERE id = $1', [session.userId, name.data]);
    res.redirect(303, '/account');
  });

  const rowId = (body: unknown) => z.object({ id: z.string().max(2_000) }).safeParse(body).data?.id;

  router.post('/account/sessions/end', async (req, res) => {
    const session = await requireSession(req, res);
    if (!session) return;
    const id = z.uuid().safeParse(rowId(req.body)).data;
    await withTransaction(db, async (tx) => {
      // The user_id check stops anyone from ending someone else's session.
      const { rowCount } = await tx.query('SELECT 1 FROM sessions WHERE id = $1 AND user_id = $2', [
        id,
        session.userId,
      ]);
      if (id && rowCount === 1) await endSessions(tx, { sessionId: id }, 'signed_out');
    });
    res.redirect(303, '/account');
  });

  router.post('/account/sessions/end-all', async (req, res) => {
    const session = await requireSession(req, res);
    if (!session) return;
    await withTransaction(db, (tx) => endSessions(tx, { userId: session.userId }, 'signed_out_everywhere'));
    await recordEvent(db, { type: 'sign_out_everywhere', userId: session.userId, ip: req.ip });
    clearCookie(res, issuer, 'session');
    res.redirect(303, '/login');
  });

  router.post('/account/passkeys/remove', async (req, res) => {
    const session = await requireSession(req, res);
    if (!session) return;
    const { rowCount } = await db.query(
      'DELETE FROM passkeys WHERE credential_id = $1 AND user_id = $2',
      [rowId(req.body), session.userId],
    );
    if (rowCount) {
      await recordEvent(db, { type: 'passkey_removed', userId: session.userId, ip: req.ip });
    }
    res.redirect(303, '/account');
  });

  router.post('/account/delete', async (req, res) => {
    const session = await requireSession(req, res);
    if (!session) return;
    if (!isRecentSignIn(session)) {
      res
        .status(403)
        .send(messagePage('Sign in again first', 'Deleting an account needs a sign-in from the last 10 minutes. Sign out, sign in and try again.'));
      return;
    }
    // Sessions, passkeys and all app access go with it (ON DELETE CASCADE).
    await db.query('DELETE FROM users WHERE id = $1', [session.userId]);
    clearCookie(res, issuer, 'session');
    res.send(messagePage('Your account is deleted', 'Your email, name, sessions and passkeys are gone.'));
  });

  return router;
}
