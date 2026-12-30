import { isIPv6 } from 'node:net';
import { sha256 } from './crypto.js';
import type { Queryable } from './db.js';

export interface RateLimit {
  readonly name: string;
  readonly max: number;
  readonly windowSeconds: number;
}

const HOUR = 3_600;
const DAY = 86_400;
const TEN_MINUTES = 600;

export const RATE_LIMITS = {
  emailPerAddress: { name: 'email-address', max: 5, windowSeconds: HOUR },
  // With 5 tries per code, this leaves 75 guesses a day against a million codes.
  emailPerAddressDaily: { name: 'email-address-day', max: 15, windowSeconds: DAY },
  // Per-IP limits leave room for a campus or office that shares one address.
  emailPerIp: { name: 'email-ip', max: 60, windowSeconds: HOUR },
  codePerIp: { name: 'code-ip', max: 60, windowSeconds: TEN_MINUTES },
  savedRequestPerIp: { name: 'saved-request-ip', max: 300, windowSeconds: TEN_MINUTES },
  passkeyPerIp: { name: 'passkey-ip', max: 60, windowSeconds: TEN_MINUTES },
  clientFailurePerIp: { name: 'client-failure-ip', max: 30, windowSeconds: TEN_MINUTES },
  demoActionPerIp: { name: 'demo-action-ip', max: 200, windowSeconds: TEN_MINUTES },
  demoPerIp: { name: 'demo-ip', max: 10, windowSeconds: HOUR },
} as const satisfies Record<string, RateLimit>;

/** One IPv6 customer controls a whole /64, so count that as a single visitor. */
export function ipKey(ip: string | undefined): string {
  if (!ip) return 'unknown';
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1];
  if (v4) return v4;
  if (!isIPv6(ip)) return ip;
  const [head = '', tail = ''] = (ip.split('%')[0] ?? '').split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const gap = ip.includes('::') ? Array<string>(8 - left.length - right.length).fill('0') : [];
  const groups = [...left, ...gap, ...right].slice(0, 4);
  return groups.map((group) => parseInt(group, 16).toString(16)).join(':');
}

function rowKey(limit: RateLimit, subject: string): string {
  // Hashed, so the table doesn't become a list of email addresses.
  return `${limit.name}:${sha256(subject)}`;
}

/** Counts one attempt and says whether it is still within the limit. */
export async function consume(db: Queryable, limit: RateLimit, subject: string): Promise<boolean> {
  const { rows } = await db.query<{ count: number }>(
    `INSERT INTO rate_limits (key, window_start, window_seconds, count)
     VALUES ($1, to_timestamp(floor(extract(epoch FROM now()) / $2::int) * $2::int), $2::int, 1)
     ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
     RETURNING count`,
    [rowKey(limit, subject), limit.windowSeconds],
  );
  return (rows[0]?.count ?? 0) <= limit.max;
}

/** Checks the limit without counting an attempt. */
export async function isBlocked(db: Queryable, limit: RateLimit, subject: string): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM rate_limits
     WHERE key = $1 AND count >= $2 AND window_start + make_interval(secs => window_seconds) > now()`,
    [rowKey(limit, subject), limit.max],
  );
  return rows.length > 0;
}
