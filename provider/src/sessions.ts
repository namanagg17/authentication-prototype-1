import { randomToken, sha256 } from './crypto.js';
import { withTransaction, type Database, type Queryable } from './db.js';

export const SESSION_LIFETIME_DAYS = 14;
const MAX_USER_AGENT_LENGTH = 300;

export interface Session {
  readonly id: string;
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly authTime: Date;
}

export async function findSession(db: Queryable, token: string): Promise<Session | undefined> {
  const { rows } = await db.query<Session>(
    `SELECT s.id, s.user_id AS "userId", s.auth_time AS "authTime", u.email,
            u.display_name AS "displayName"
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()`,
    [sha256(token)],
  );
  return rows[0];
}

/**
 * Ends sessions and cancels the app access they produced. Sessions go first:
 * a code exchange locks its session, so every grant it creates is visible here.
 */
export async function endSessions(
  tx: Queryable,
  where: { sessionId: string } | { userId: string },
  reason: string,
): Promise<void> {
  const [column, value] =
    'sessionId' in where ? (['id', where.sessionId] as const) : (['user_id', where.userId] as const);
  await tx.query(
    `UPDATE sessions SET revoked_at = now() WHERE ${column} = $1 AND revoked_at IS NULL`,
    [value],
  );
  await tx.query(
    `UPDATE grants SET revoked_at = now(), revoked_reason = $2
     WHERE ${column === 'id' ? 'session_id' : 'user_id'} = $1 AND revoked_at IS NULL`,
    [value, reason],
  );
}

/**
 * Signs a user in and returns the new cookie value. It is always a fresh value, so
 * a cookie planted before sign-in is useless. Signing in again as the same user
 * keeps the session, and with it the access apps already have.
 */
export async function startSession(
  db: Database,
  userId: string,
  userAgent: string,
  currentToken: string | undefined,
): Promise<string> {
  const token = randomToken();
  await withTransaction(db, async (tx) => {
    const current = currentToken ? await findSession(tx, currentToken) : undefined;
    if (current?.userId === userId) {
      const { rowCount } = await tx.query(
        `UPDATE sessions SET token_hash = $2, auth_time = now(),
                expires_at = now() + make_interval(days => $3)
         WHERE id = $1 AND revoked_at IS NULL`,
        [current.id, sha256(token), SESSION_LIFETIME_DAYS],
      );
      if (rowCount === 1) return;
    } else if (current) {
      await endSessions(tx, { sessionId: current.id }, 'switched_user');
    }
    await tx.query(
      `INSERT INTO sessions (token_hash, user_id, user_agent, expires_at)
       VALUES ($1, $2, $3, now() + make_interval(days => $4))`,
      [sha256(token), userId, userAgent.slice(0, MAX_USER_AGENT_LENGTH), SESSION_LIFETIME_DAYS],
    );
  });
  return token;
}
