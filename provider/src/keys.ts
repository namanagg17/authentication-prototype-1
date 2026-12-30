import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type JWK,
  type JWTPayload,
} from 'jose';
import { z } from 'zod';
import { withTransaction, type Database } from './db.js';

const ALGORITHM = 'RS256';
// Longer than any token we sign, so tokens stay valid after a key is retired.
const PUBLISH_RETIRED_FOR = '1 day';

const privateKeysSchema = z.object({
  keys: z.array(z.looseObject({ kid: z.string(), kty: z.literal('RSA'), d: z.string() })).min(1),
});

export type TokenType = 'at+jwt' | 'JWT';

export interface KeyStore {
  sign(type: TokenType, claims: JWTPayload, lifetimeSeconds: number): Promise<string>;
  /** Checks the signature, algorithm, type, issuer and expiry. */
  verify(type: TokenType, token: string, options?: { allowExpired: boolean }): Promise<JWTPayload>;
  publicJwks(): Promise<{ keys: JWK[] }>;
}

export async function generatePrivateJwk(): Promise<JWK> {
  const { privateKey } = await generateKeyPair(ALGORITHM, { extractable: true });
  const jwk = await exportJWK(privateKey);
  return { ...jwk, alg: ALGORITHM, use: 'sig', kid: await calculateJwkThumbprint(jwk) };
}

function toPublicJwk({ kty, n, e, kid }: JWK): JWK {
  return { kty, n, e, kid, alg: ALGORITHM, use: 'sig' } as JWK;
}

/** Records the public half of each key. The first key ever seen becomes active. */
async function syncPublicKeys(db: Database, keys: readonly JWK[]): Promise<void> {
  await withTransaction(db, async (tx) => {
    await tx.query('LOCK TABLE signing_keys IN EXCLUSIVE MODE');
    for (const key of keys) {
      await tx.query(
        `INSERT INTO signing_keys (kid, public_jwk, status)
         VALUES ($1, $2, CASE WHEN EXISTS (SELECT 1 FROM signing_keys WHERE status = 'active')
                              THEN 'next' ELSE 'active' END)
         ON CONFLICT (kid) DO NOTHING`,
        [key.kid, toPublicJwk(key)],
      );
    }
  });
}

/** Starts signing with the waiting key. Tokens from the old key stay valid until they expire. */
export async function activateNextKey(db: Database): Promise<string> {
  return withTransaction(db, async (tx) => {
    await tx.query('LOCK TABLE signing_keys IN EXCLUSIVE MODE');
    const { rows } = await tx.query<{ kid: string }>(
      `SELECT kid FROM signing_keys WHERE status = 'next' ORDER BY created_at LIMIT 1`,
    );
    const next = rows[0]?.kid;
    if (!next) throw new Error('No new key is waiting. Add one to the key set and restart first.');
    await tx.query(
      `UPDATE signing_keys SET status = 'retired', retired_at = now() WHERE status = 'active'`,
    );
    await tx.query(`UPDATE signing_keys SET status = 'active' WHERE kid = $1`, [next]);
    return next;
  });
}

export async function createKeyStore(
  db: Database,
  issuer: string,
  privateJwks: unknown,
): Promise<KeyStore> {
  const { keys } = privateKeysSchema.parse(privateJwks);
  await syncPublicKeys(db, keys);
  const privateKeys = new Map(
    await Promise.all(
      keys.map(async (key) => [key.kid, await importJWK(key as JWK, ALGORITHM)] as const),
    ),
  );

  async function publicJwks(): Promise<{ keys: JWK[] }> {
    const { rows } = await db.query<{ public_jwk: JWK }>(
      `SELECT public_jwk FROM signing_keys
       WHERE status <> 'retired' OR retired_at > now() - $1::interval
       ORDER BY created_at DESC`,
      [PUBLISH_RETIRED_FOR],
    );
    return { keys: rows.map((row) => row.public_jwk) };
  }

  return {
    publicJwks,

    async sign(type, claims, lifetimeSeconds) {
      const { rows } = await db.query<{ kid: string }>(
        `SELECT kid FROM signing_keys WHERE status = 'active'`,
      );
      const kid = rows[0]?.kid;
      const key = kid && privateKeys.get(kid);
      if (!key) throw new Error('The active signing key is not loaded');
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({ ...claims, iss: issuer, iat: now, exp: now + lifetimeSeconds })
        .setProtectedHeader({ alg: ALGORITHM, kid, typ: type })
        .sign(key);
    },

    async verify(type, token, options) {
      const { payload } = await jwtVerify(token, createLocalJWKSet(await publicJwks()), {
        issuer,
        typ: type,
        algorithms: [ALGORITHM],
        ...(options?.allowExpired ? { currentDate: new Date(0) } : {}),
      });
      return payload;
    },
  };
}
