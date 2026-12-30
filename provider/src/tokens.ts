import { createHash } from 'node:crypto';
import type { Client } from './clients.js';
import { randomToken, safeEqual, sha256 } from './crypto.js';
import { withTransaction, type Database, type Queryable } from './db.js';
import { recordEvent } from './events.js';
import type { KeyStore } from './keys.js';
import { invalidGrant, OAuthError } from './oauth-error.js';

export const ACCESS_TOKEN_SECONDS = 300;
const ID_TOKEN_SECONDS = 600;
export const GRACE_SECONDS = 10;
const GRACE_ACCESS_TOKEN_SECONDS = 60;
const REFRESH_IDLE_DAYS = 14;
const GRANT_MAX_DAYS = 60;

export interface TokenResponse {
  readonly access_token: string;
  readonly token_type: 'Bearer';
  readonly expires_in: number;
  readonly scope: string;
  readonly id_token?: string;
  readonly refresh_token?: string;
}

interface Grant {
  readonly id: string;
  readonly clientId: string;
  readonly userId: string;
  readonly sessionId: string | null;
  readonly scope: string;
  readonly authTime: Date;
}

const GRANT_COLUMNS = `id, client_id AS "clientId", user_id AS "userId",
  session_id AS "sessionId", scope, auth_time AS "authTime"`;

export async function createGrant(
  tx: Queryable,
  grant: Omit<Grant, 'id'>,
): Promise<{ grant: Grant; refreshToken: string }> {
  const { rows } = await tx.query<Grant>(
    `INSERT INTO grants (client_id, user_id, session_id, scope, auth_time, expires_at)
     VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6)) RETURNING ${GRANT_COLUMNS}`,
    [grant.clientId, grant.userId, grant.sessionId, grant.scope, grant.authTime, GRANT_MAX_DAYS],
  );
  const created = rows[0];
  if (!created) throw new Error('Grant was not created');
  return { grant: created, refreshToken: await insertRefreshToken(tx, created.id) };
}

async function insertRefreshToken(tx: Queryable, grantId: string): Promise<string> {
  const token = randomToken();
  await tx.query(
    `INSERT INTO refresh_tokens (token_hash, grant_id, expires_at)
     VALUES ($1, $2, now() + make_interval(days => $3))`,
    [sha256(token), grantId, REFRESH_IDLE_DAYS],
  );
  return token;
}

async function revokeGrant(tx: Queryable, grantId: string, reason: string): Promise<void> {
  await tx.query(
    `UPDATE grants SET revoked_at = now(), revoked_reason = $2 WHERE id = $1 AND revoked_at IS NULL`,
    [grantId, reason],
  );
}

function signAccessToken(
  keys: KeyStore,
  grant: Grant,
  scope: string,
  seconds: number,
): Promise<string> {
  return keys.sign(
    'at+jwt',
    {
      sub: grant.userId,
      aud: grant.clientId,
      client_id: grant.clientId,
      scope,
      jti: randomToken(),
      grant_id: grant.id,
    },
    seconds,
  );
}

export async function issueTokens(
  keys: KeyStore,
  grant: Grant,
  options: { refreshToken: string; scope?: string | undefined; nonce?: string | undefined },
): Promise<TokenResponse> {
  const scope = options.scope ?? grant.scope;
  return {
    access_token: await signAccessToken(keys, grant, scope, ACCESS_TOKEN_SECONDS),
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_SECONDS,
    scope,
    refresh_token: options.refreshToken,
    id_token: await keys.sign(
      'JWT',
      {
        sub: grant.userId,
        aud: grant.clientId,
        auth_time: Math.floor(grant.authTime.getTime() / 1000),
        ...(options.nonce ? { nonce: options.nonce } : {}),
        ...(grant.sessionId ? { sid: grant.sessionId } : {}),
      },
      ID_TOKEN_SECONDS,
    ),
  };
}

function pkceMatches(challenge: string | null, verifier: string | undefined): boolean {
  // A verifier without a challenge means someone removed the challenge on the way in.
  if (challenge === null) return verifier === undefined;
  if (verifier === undefined || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  return safeEqual(createHash('sha256').update(verifier).digest('base64url'), challenge);
}

interface CodeRow {
  readonly clientId: string;
  readonly sessionId: string;
  readonly redirectUri: string;
  readonly scope: string;
  readonly nonce: string | null;
  readonly codeChallenge: string | null;
  readonly expired: boolean;
  readonly used: boolean;
  readonly grantId: string | null;
}

export async function exchangeCode(
  { db, keys }: { db: Database; keys: KeyStore },
  client: Client,
  input: { code: string; redirectUri: string; codeVerifier?: string | undefined; ip?: string | undefined },
): Promise<TokenResponse> {
  const result = await withTransaction(db, async (tx) => {
    const { rows } = await tx.query<CodeRow>(
      `SELECT client_id AS "clientId", session_id AS "sessionId", redirect_uri AS "redirectUri",
              scope, nonce, code_challenge AS "codeChallenge", expires_at <= now() AS expired,
              used_at IS NOT NULL AS used, grant_id AS "grantId"
       FROM auth_codes WHERE code_hash = $1 FOR UPDATE`,
      [sha256(input.code)],
    );
    const code = rows[0];
    if (!code || code.clientId !== client.id) return invalidGrant('The code is not valid');
    if (code.used) {
      // Two parties hold this code, and one of them stole it. We can't tell which.
      if (code.grantId) await revokeGrant(tx, code.grantId, 'code_reused');
      await recordEvent(tx, {
        type: 'code_reused',
        clientId: client.id,
        grantId: code.grantId ?? undefined,
        ip: input.ip,
      });
      return invalidGrant('The code was already used');
    }
    if (code.expired) return invalidGrant('The code has expired');
    if (code.redirectUri !== input.redirectUri) return invalidGrant('redirect_uri does not match');
    if (!pkceMatches(code.codeChallenge, input.codeVerifier)) {
      return invalidGrant('code_verifier does not match');
    }

    // Locked against a sign-out happening at the same moment (see endSessions).
    const { rows: sessions } = await tx.query<{ userId: string; authTime: Date }>(
      `SELECT user_id AS "userId", auth_time AS "authTime" FROM sessions
       WHERE id = $1 AND revoked_at IS NULL FOR SHARE`,
      [code.sessionId],
    );
    const session = sessions[0];
    if (!session) return invalidGrant('The user has signed out');

    const created = await createGrant(tx, {
      clientId: client.id,
      userId: session.userId,
      sessionId: code.sessionId,
      scope: code.scope,
      authTime: session.authTime,
    });
    await tx.query('UPDATE auth_codes SET used_at = now(), grant_id = $2 WHERE code_hash = $1', [
      sha256(input.code),
      created.grant.id,
    ]);
    return { ...created, nonce: code.nonce ?? undefined };
  });
  if (result instanceof OAuthError) throw result;
  return issueTokens(keys, result.grant, result);
}

/**
 * Swaps a refresh token for new tokens. Each token works once. Using it again:
 * - within GRACE_SECONDS, is treated as two requests crossing: the caller gets a
 *   one-minute access token and no refresh token;
 * - after that, is treated as theft: the whole family is cancelled.
 */
export async function refreshTokens(
  { db, keys }: { db: Database; keys: KeyStore },
  client: Pick<Client, 'id'>,
  input: { refreshToken: string; scope?: string | undefined; ip?: string | undefined },
): Promise<TokenResponse> {
  const tokenHash = sha256(input.refreshToken);
  const result = await withTransaction(db, async (tx) => {
    const { rows: found } = await tx.query<{ grantId: string }>(
      'SELECT grant_id AS "grantId" FROM refresh_tokens WHERE token_hash = $1',
      [tokenHash],
    );
    const grantId = found[0]?.grantId;
    if (!grantId) return invalidGrant('The refresh token is not valid');

    // One lock per family. Rotation, replay and sign-out all take turns on this row.
    const { rows: grants } = await tx.query<Grant & { alive: boolean }>(
      `SELECT ${GRANT_COLUMNS}, revoked_at IS NULL AND expires_at > now() AS alive
       FROM grants WHERE id = $1 FOR UPDATE`,
      [grantId],
    );
    const grant = grants[0];
    if (!grant) return invalidGrant('The refresh token is not valid');
    if (grant.clientId !== client.id) {
      await recordEvent(tx, {
        type: 'refresh_token_wrong_client',
        clientId: client.id,
        grantId,
        ip: input.ip,
      });
      return invalidGrant('The refresh token is not valid');
    }
    if (!grant.alive) return invalidGrant('The refresh token was revoked or has expired');

    // Read the token only now: while we waited for the lock, it may have been rotated.
    const { rows: tokens } = await tx.query<{ expired: boolean; rotatedSecondsAgo: number | null }>(
      `SELECT expires_at <= now() AS expired,
              extract(epoch FROM clock_timestamp() - rotated_at)::float8 AS "rotatedSecondsAgo"
       FROM refresh_tokens WHERE token_hash = $1`,
      [tokenHash],
    );
    const token = tokens[0];
    if (!token) return invalidGrant('The refresh token is not valid');

    if (token.rotatedSecondsAgo !== null && token.rotatedSecondsAgo >= GRACE_SECONDS) {
      await revokeGrant(tx, grantId, 'refresh_token_replayed');
      await recordEvent(tx, {
        type: 'refresh_token_replayed',
        userId: grant.userId,
        clientId: client.id,
        grantId,
        ip: input.ip,
      });
      return invalidGrant('The refresh token was already used');
    }

    const granted = grant.scope.split(' ');
    const requested = input.scope?.split(' ').filter(Boolean);
    if (requested && !(requested.length > 0 && requested.every((item) => granted.includes(item)))) {
      return new OAuthError('invalid_scope', 'The scope is wider than what was granted');
    }
    const scope = requested?.join(' ') ?? grant.scope;

    if (token.rotatedSecondsAgo !== null) return { grant, scope, refreshToken: undefined };
    if (token.expired) return invalidGrant('The refresh token was revoked or has expired');

    await tx.query('UPDATE refresh_tokens SET rotated_at = clock_timestamp() WHERE token_hash = $1', [
      tokenHash,
    ]);
    return { grant, scope, refreshToken: await insertRefreshToken(tx, grantId) };
  });
  if (result instanceof OAuthError) throw result;

  const { grant, scope, refreshToken } = result;
  if (refreshToken) return issueTokens(keys, grant, { refreshToken, scope });
  return {
    access_token: await signAccessToken(keys, grant, scope, GRACE_ACCESS_TOKEN_SECONDS),
    token_type: 'Bearer',
    expires_in: GRACE_ACCESS_TOKEN_SECONDS,
    scope,
  };
}

/** RFC 7009. A token that doesn't exist is not an error: it already doesn't work. */
export async function revokeRefreshToken(db: Database, client: Client, token: string): Promise<void> {
  await db.query(
    `UPDATE grants SET revoked_at = now(), revoked_reason = 'revoked_by_app'
     WHERE id = (SELECT grant_id FROM refresh_tokens WHERE token_hash = $1)
       AND client_id = $2 AND revoked_at IS NULL`,
    [sha256(token), client.id],
  );
}

/** Returns the user's claims, or undefined if the access token no longer counts. */
export async function readUserInfo(
  { db, keys }: { db: Database; keys: KeyStore },
  accessToken: string,
): Promise<Record<string, unknown> | undefined> {
  const payload = await keys.verify('at+jwt', accessToken).catch(() => undefined);
  if (!payload) return undefined;
  const { rows } = await db.query<{ id: string; email: string; displayName: string }>(
    `SELECT u.id, u.email, u.display_name AS "displayName"
     FROM grants g JOIN users u ON u.id = g.user_id
     WHERE g.id = $1 AND g.revoked_at IS NULL`,
    [payload.grant_id],
  );
  const user = rows[0];
  if (!user) return undefined;
  const scopes = String(payload.scope).split(' ');
  return {
    sub: user.id,
    ...(scopes.includes('profile') ? { name: user.displayName } : {}),
    ...(scopes.includes('email') ? { email: user.email, email_verified: true } : {}),
  };
}
