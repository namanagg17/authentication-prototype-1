import { randomUUID } from 'node:crypto';
import { sha256 } from './crypto.js';
import { withTransaction, type Database, type Queryable } from './db.js';
import { createGrant } from './tokens.js';

export const DEMO_CLIENT = { id: 'replay-demo' };
const DEMO_MINUTES = 60;

/** Creates an account nobody can sign in to, and a refresh token for it. */
export async function startDemo(db: Database): Promise<string> {
  return withTransaction(db, async (tx) => {
    const { rows } = await tx.query<{ id: string }>(
      `INSERT INTO users (email, display_name, demo_expires_at)
       VALUES ($1, 'Demo visitor', now() + make_interval(mins => $2)) RETURNING id`,
      // .invalid is reserved, so no real address can ever match.
      [`${randomUUID()}@demo.invalid`, DEMO_MINUTES],
    );
    const user = rows[0];
    if (!user) throw new Error('Demo user was not created');
    const { refreshToken } = await createGrant(tx, {
      clientId: DEMO_CLIENT.id,
      userId: user.id,
      sessionId: null,
      scope: 'openid',
      authTime: new Date(),
    });
    return refreshToken;
  });
}

export interface DemoFamily {
  readonly revokedReason: string | null;
  readonly tokens: readonly { fingerprint: string; createdAt: Date; rotatedAt: Date | null }[];
}

/** Shows the family a demo token belongs to. Any other token looks unknown. */
export async function readDemoFamily(
  db: Queryable,
  token: string,
): Promise<DemoFamily | undefined> {
  const { rows } = await db.query<DemoFamily['tokens'][number] & { revokedReason: string | null }>(
    `SELECT left(t.token_hash, 8) AS fingerprint, t.created_at AS "createdAt",
            t.rotated_at AS "rotatedAt", g.revoked_reason AS "revokedReason"
     FROM refresh_tokens t JOIN grants g ON g.id = t.grant_id JOIN users u ON u.id = g.user_id
     WHERE g.id = (SELECT grant_id FROM refresh_tokens WHERE token_hash = $1)
       AND g.client_id = $2 AND u.demo_expires_at IS NOT NULL
     ORDER BY t.created_at`,
    [sha256(token), DEMO_CLIENT.id],
  );
  if (!rows[0]) return undefined;
  return {
    revokedReason: rows[0].revokedReason,
    tokens: rows.map(({ fingerprint, createdAt, rotatedAt }) => ({ fingerprint, createdAt, rotatedAt })),
  };
}
