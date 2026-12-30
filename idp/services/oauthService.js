/**
 * OAuth Service
 * Handles authorization code creation for the OAuth2 Authorization Code Flow.
 */
import crypto from 'crypto';
import { hashToken } from '../utils/crypto.js';
import { AUTH_CODE_TTL_MS } from '../config/env.js';

export async function createAuthCode(dbPool, userId, clientId, redirectUri, codeChallenge, codeChallengeMethod = 'S256') {
  if (!codeChallenge || typeof codeChallenge !== 'string') {
    throw new Error('PKCE code_challenge is required');
  }
  if (codeChallengeMethod !== 'S256') {
    throw new Error('Unsupported PKCE code_challenge_method. Only S256 is supported.');
  }

  const code = crypto.randomBytes(20).toString('hex');
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + AUTH_CODE_TTL_MS); // 5 mins
  
  await dbPool.query(
    'INSERT INTO auth_codes (code_hash, user_id, client_id, redirect_uri, expires_at, code_challenge, code_challenge_method) VALUES ($1, $2, $3, $4, $5, $6, $7)',
    [codeHash, userId, clientId, redirectUri, expiresAt, codeChallenge, codeChallengeMethod]
  );
  return code;
}
