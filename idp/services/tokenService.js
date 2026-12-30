/**
 * Token Service
 * ---------------
 * Handles the OAuth2 token exchange: validates and consumes an authorization
 * code, then issues RS256-signed access_token and id_token JWTs.
 */
import jwt from 'jsonwebtoken';
import { hashToken } from '../utils/crypto.js';
import { getPrivateKey, getJwk } from '../utils/jwt.js';
import { ACCESS_TOKEN_TTL_SECONDS, ID_TOKEN_TTL_SECONDS } from '../config/env.js';
import { verifyCodeChallenge } from '../../shared-auth/pkce.js';

/**
 * Exchanges an authorization code for JWT tokens.
 *
 * @param {object} dbPool - PostgreSQL connection pool
 * @param {object} req - Express request object
 * @param {object} res - Express response object
 */
export async function handleTokenExchange(dbPool, req, res) {
  const { code, client_id, redirect_uri, code_verifier } = req.body;

  if (!code || !client_id || !redirect_uri) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Code, client_id, and redirect_uri are required' });
  }

  if (!code_verifier) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'PKCE code_verifier is required' });
  }

  const client = await dbPool.connect();
  try {
    await client.query('BEGIN');
    const codeHash = hashToken(code);

    // Retrieve and lock the code row to prevent race conditions
    const result = await client.query(
      `SELECT ac.user_id, u.email, u.role, ac.expires_at, ac.client_id, ac.redirect_uri, ac.code_challenge, ac.code_challenge_method
       FROM auth_codes ac
       JOIN users u ON ac.user_id = u.id
       WHERE ac.code_hash = $1
       FOR UPDATE OF ac`,
      [codeHash]
    );

    if (result.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired authorization code' });
    }

    const codeData = result.rows[0];

    // Validate code parameters & expiry BEFORE deletion
    if (new Date(codeData.expires_at) < new Date() || codeData.client_id !== client_id || codeData.redirect_uri !== redirect_uri) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code expired or mismatched client' });
    }

    // PKCE verification: constant-time S256 challenge comparison
    const pkceValid = verifyCodeChallenge(code_verifier, codeData.code_challenge, codeData.code_challenge_method);
    if (!pkceValid) {
      // Single-use security: Delete the authorization code on failed exchange attempt to prevent brute-forcing
      await client.query('DELETE FROM auth_codes WHERE code_hash = $1', [codeHash]);
      await client.query('COMMIT');
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Failed PKCE verification: invalid code_verifier' });
    }

    // Success: Consume code (single-use enforcement)
    await client.query('DELETE FROM auth_codes WHERE code_hash = $1', [codeHash]);
    await client.query('COMMIT');

    const privateKey = getPrivateKey();
    const jwk = getJwk();

    const payload = {
      sub: codeData.user_id,
      email: codeData.email,
      role: codeData.role,
      iss: 'central-idp',
      aud: client_id
    };

    const accessToken = jwt.sign(payload, privateKey, { algorithm: 'RS256', expiresIn: ACCESS_TOKEN_TTL_SECONDS, keyid: jwk.kid });
    const idToken = jwt.sign(
      { ...payload, auth_time: Math.floor(Date.now() / 1000) },
      privateKey,
      { algorithm: 'RS256', expiresIn: ID_TOKEN_TTL_SECONDS, keyid: jwk.kid }
    );

    res.json({
      access_token: accessToken,
      id_token: idToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_TTL_SECONDS
    });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[OAuth2] Authorization code exchange failed in POST /oauth/token route handler. Details: ', err);
    res.status(500).json({ error: 'server_error', message: 'Internal server error' });
  } finally {
    client.release();
  }
}
