import { randomInt } from 'node:crypto';
import { randomToken, safeEqual, sha256 } from './crypto.js';
import type { Queryable } from './db.js';
import type { SendEmail } from './email.js';
import { SERVICE_NAME } from './pages.js';

export const LOGIN_CODE_MINUTES = 10;
export const MAX_CODE_ATTEMPTS = 5;
const CODE_LENGTH = 6;

/**
 * Six digits are quick to guess from a plain hash. Mixing in the browser's cookie,
 * which we only store hashed, makes a leaked database useless for guessing.
 */
function hashCode(browserToken: string, code: string): string {
  return sha256(`${browserToken}:${code}`);
}

/** Emails a code and returns the cookie value that ties it to this browser. */
export async function sendLoginCode(
  { db, sendEmail }: { db: Queryable; sendEmail: SendEmail },
  email: string,
  requestId: string | undefined,
): Promise<string> {
  const browserToken = randomToken();
  const code = String(randomInt(10 ** CODE_LENGTH)).padStart(CODE_LENGTH, '0');
  await db.query(
    `INSERT INTO login_codes (browser_hash, email, code_hash, request_id, expires_at)
     VALUES ($1, $2, $3, $4, now() + make_interval(mins => $5))`,
    [sha256(browserToken), email, hashCode(browserToken, code), requestId, LOGIN_CODE_MINUTES],
  );
  await sendEmail({
    to: email,
    subject: `${code} is your ${SERVICE_NAME} code`,
    text: `Your sign-in code is ${code}. It works for ${LOGIN_CODE_MINUTES} minutes, only in the browser where you asked for it.\n\nIf you didn't ask for it, ignore this email. Never share the code with anyone.`,
  });
  return browserToken;
}

export type CodeCheck =
  | { readonly kind: 'ok'; readonly email: string; readonly requestId: string | undefined }
  | { readonly kind: 'wrong' }
  | { readonly kind: 'expired' };

export async function checkLoginCode(
  db: Queryable,
  browserToken: string,
  code: string,
): Promise<CodeCheck> {
  // Count the attempt before comparing, so parallel guesses can't share one.
  const { rows } = await db.query<{ email: string; codeHash: string; requestId: string | null }>(
    `UPDATE login_codes SET attempts = attempts + 1
     WHERE browser_hash = $1 AND expires_at > now() AND attempts < $2
     RETURNING email, code_hash AS "codeHash", request_id AS "requestId"`,
    [sha256(browserToken), MAX_CODE_ATTEMPTS],
  );
  const row = rows[0];
  if (!row) return { kind: 'expired' };
  if (!safeEqual(row.codeHash, hashCode(browserToken, code))) return { kind: 'wrong' };
  // Only one request can delete the row, so a code can't sign in twice.
  const { rowCount } = await db.query('DELETE FROM login_codes WHERE browser_hash = $1', [
    sha256(browserToken),
  ]);
  if (rowCount !== 1) return { kind: 'expired' };
  return { kind: 'ok', email: row.email, requestId: row.requestId ?? undefined };
}

export async function findOrCreateUser(db: Queryable, email: string): Promise<string> {
  const { rows } = await db.query<{ id: string }>(
    `INSERT INTO users (email, display_name) VALUES ($1, split_part($1, '@', 1))
     ON CONFLICT (lower(email)) DO UPDATE SET email = users.email RETURNING id`,
    [email],
  );
  const id = rows[0]?.id;
  if (!id) throw new Error('User was not created');
  return id;
}
