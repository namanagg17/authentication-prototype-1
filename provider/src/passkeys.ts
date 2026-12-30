import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { randomToken, sha256 } from './crypto.js';
import type { Queryable } from './db.js';
import { SERVICE_NAME } from './pages.js';
import type { Session } from './sessions.js';

export const CHALLENGE_MINUTES = 5;

interface Site {
  readonly db: Queryable;
  readonly issuer: string;
}

const expectations = (issuer: string, challenge: string) => ({
  expectedChallenge: challenge,
  expectedOrigin: issuer,
  expectedRPID: new URL(issuer).hostname,
  // A passkey replaces the whole sign-in, so the device must check it's really them.
  requireUserVerification: true,
});

async function saveChallenge(db: Queryable, challenge: string, userId?: string): Promise<string> {
  const browserToken = randomToken();
  await db.query(
    `INSERT INTO passkey_challenges (browser_hash, challenge, user_id, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(mins => $4))`,
    [sha256(browserToken), challenge, userId, CHALLENGE_MINUTES],
  );
  return browserToken;
}

/** Deletes the challenge as it reads it, so a response can't be sent twice. */
async function takeChallenge(
  db: Queryable,
  browserToken: string,
): Promise<{ challenge: string; userId: string | null } | undefined> {
  const { rows } = await db.query<{ challenge: string; userId: string | null; live: boolean }>(
    `DELETE FROM passkey_challenges WHERE browser_hash = $1
     RETURNING challenge, user_id AS "userId", expires_at > now() AS live`,
    [sha256(browserToken)],
  );
  return rows[0]?.live ? rows[0] : undefined;
}

export async function startRegistration({ db, issuer }: Site, session: Session) {
  const { rows } = await db.query<{ id: string; transports: AuthenticatorTransport[] }>(
    'SELECT credential_id AS id, transports FROM passkeys WHERE user_id = $1',
    [session.userId],
  );
  const options = await generateRegistrationOptions({
    rpName: SERVICE_NAME,
    rpID: new URL(issuer).hostname,
    userName: session.email,
    userDisplayName: session.displayName,
    userID: new TextEncoder().encode(session.userId),
    excludeCredentials: rows,
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  return { options, browserToken: await saveChallenge(db, options.challenge, session.userId) };
}

export async function finishRegistration(
  { db, issuer }: Site,
  session: Session,
  browserToken: string,
  response: RegistrationResponseJSON,
): Promise<boolean> {
  const pending = await takeChallenge(db, browserToken);
  if (pending?.userId !== session.userId) return false;
  const result = await verifyRegistrationResponse({
    response,
    ...expectations(issuer, pending.challenge),
  }).catch(() => undefined);
  if (!result?.verified) return false;
  const { credential } = result.registrationInfo;
  const { rowCount } = await db.query(
    `INSERT INTO passkeys (credential_id, user_id, public_key, counter, transports)
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
    [
      credential.id,
      session.userId,
      Buffer.from(credential.publicKey),
      credential.counter,
      credential.transports ?? [],
    ],
  );
  return rowCount === 1;
}

/** Works without an email address: the device offers the passkeys it has for this site. */
export async function startAuthentication({ db, issuer }: Site) {
  const options = await generateAuthenticationOptions({
    rpID: new URL(issuer).hostname,
    userVerification: 'required',
  });
  return { options, browserToken: await saveChallenge(db, options.challenge) };
}

/** Returns the user the passkey belongs to, or undefined if anything doesn't check out. */
export async function finishAuthentication(
  { db, issuer }: Site,
  browserToken: string,
  response: AuthenticationResponseJSON,
): Promise<string | undefined> {
  const pending = await takeChallenge(db, browserToken);
  // A challenge made for adding a passkey must not be usable for signing in.
  if (!pending || pending.userId !== null) return undefined;
  const { rows } = await db.query<{ userId: string; publicKey: Buffer; counter: string }>(
    `SELECT user_id AS "userId", public_key AS "publicKey", counter FROM passkeys WHERE credential_id = $1`,
    [response.id],
  );
  const passkey = rows[0];
  if (!passkey) return undefined;
  const result = await verifyAuthenticationResponse({
    response,
    credential: {
      id: response.id,
      publicKey: new Uint8Array(passkey.publicKey),
      counter: Number(passkey.counter),
    },
    ...expectations(issuer, pending.challenge),
  }).catch(() => undefined);
  if (!result?.verified) return undefined;
  await db.query(
    'UPDATE passkeys SET counter = $2, last_used_at = now() WHERE credential_id = $1',
    [response.id, result.authenticationInfo.newCounter],
  );
  return passkey.userId;
}
