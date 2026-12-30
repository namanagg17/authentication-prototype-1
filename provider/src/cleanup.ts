import type { Queryable } from './db.js';

const INTERVAL_MS = 10 * 60_000;

const STATEMENTS = [
  'DELETE FROM users WHERE demo_expires_at < now()',
  'DELETE FROM authorization_requests WHERE expires_at < now()',
  'DELETE FROM login_codes WHERE expires_at < now()',
  'DELETE FROM passkey_challenges WHERE expires_at < now()',
  // Kept for a day after expiry, so a late second use still cancels its tokens.
  "DELETE FROM auth_codes WHERE expires_at < now() - interval '1 day'",
  'DELETE FROM rate_limits WHERE window_start + make_interval(secs => window_seconds) < now()',
  "DELETE FROM grants WHERE least(revoked_at, expires_at) < now() - interval '30 days'",
  "DELETE FROM sessions WHERE least(revoked_at, expires_at) < now() - interval '30 days'",
  "DELETE FROM security_events WHERE created_at < now() - interval '90 days'",
];

export async function cleanUp(db: Queryable): Promise<void> {
  for (const statement of STATEMENTS) await db.query(statement);
}

export function startCleanup(db: Queryable): NodeJS.Timeout {
  return setInterval(() => {
    cleanUp(db).catch((error: unknown) => {
      console.error('Cleanup failed:', error);
    });
  }, INTERVAL_MS).unref();
}
