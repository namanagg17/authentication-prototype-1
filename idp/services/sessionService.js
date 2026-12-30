/**
 * Session Service
 * ----------------
 * Orchestrates session validation for check-session and profile endpoints.
 */
import { hashToken } from '../utils/crypto.js';
import { validateClient } from '../config/clients.js';
import { IDP_COOKIE_OPTIONS } from '../config/cookieConfig.js';
import { rotateSession } from './rotationService.js';
import { createAuthCode } from './oauthService.js';

/**
 * Handles GET /api/check-session — validates the session cookie,
 * performs RTR, and optionally issues an OAuth authorization code
 * for consumer-service SSO.
 *
 * @param {object} dbPool - PostgreSQL connection pool
 * @param {object} req - Express request object
 * @param {object} res - Express response object
 */
export async function handleCheckSession(dbPool, req, res) {
  const { idp_session } = req.cookies;
  if (!idp_session) {
    return res.json({ authenticated: false });
  }

  try {
    const sessionHash = hashToken(idp_session);
    const rotation = await rotateSession(dbPool, sessionHash, req);

    if (!rotation.authenticated) {
      res.clearCookie('idp_session');
      return res.json({ authenticated: false, reason: rotation.reason });
    }

    // Issue the new cookie only on a real rotation.
    // During a grace-period hit the new token's plaintext is unavailable
    // (only its hash is in the DB), so the browser keeps its existing cookie.
    // Browser cookies are shared across all tabs for the same origin, so the
    // browser will already hold the new token from Tab A's earlier response.
    if (!rotation.isGracePeriod && rotation.newToken) {
      res.cookie('idp_session', rotation.newToken, IDP_COOKIE_OPTIONS);
    }

    // Optionally issue an OAuth authorization code for consumer-service SSO
    const { client_id, redirect_uri, state, code_challenge, code_challenge_method } = req.query;
    let code = null;
    let stateParam = null;

    if (client_id && redirect_uri) {
      if (!validateClient(client_id, redirect_uri)) {
        return res.status(400).json({ error: 'invalid_request', message: 'Invalid client_id or redirect_uri' });
      }
      if (!code_challenge) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'PKCE code_challenge is required' });
      }
      const challengeMethod = code_challenge_method || 'S256';
      if (challengeMethod !== 'S256') {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Transform algorithm not supported. Only S256 is supported.' });
      }
      // A retired token must not be able to sign in to apps, even inside the grace
      // window. A real second tab retries and sends the new cookie from the first.
      if (rotation.isGracePeriod) {
        return res.json({ authenticated: true, user: rotation.user, code: null, state: null, retry: true });
      }
      code = await createAuthCode(dbPool, rotation.user.id, client_id, redirect_uri, code_challenge, challengeMethod);
      if (state) stateParam = state;
    }

    res.json({
      authenticated: true,
      user: rotation.user,
      code,
      state: stateParam
    });
  } catch (err) {
    console.error('[RTR] Refresh token rotation failed in GET /api/check-session route handler. The database transaction was rolled back. Possible cause: DB query execution failure or connection pool exhaustion. Details: ', err);
    res.status(503).json({ error: 'service_unavailable', message: 'Session store temporarily unavailable' });
  }
}

/**
 * Handles GET /api/me — returns the authenticated user's profile.
 *
 * @param {object} dbPool - PostgreSQL connection pool
 * @param {object} req - Express request object
 * @param {object} res - Express response object
 */
export async function handleProfile(dbPool, req, res) {
  const { idp_session } = req.cookies;
  if (!idp_session) {
    return res.status(401).json({ error: 'unauthorized', message: 'No active session' });
  }

  try {
    const sessionHash = hashToken(idp_session);
    const result = await dbPool.query(
      `SELECT s.id, u.email, u.role, s.expires_at, s.revoked 
       FROM sessions s 
       JOIN users u ON s.user_id = u.id 
       WHERE s.refresh_token_hash = $1`,
      [sessionHash]
    );

    if (result.rowCount === 0) {
      return res.status(401).json({ error: 'unauthorized', message: 'Invalid session' });
    }

    const session = result.rows[0];
    if (session.revoked) {
      res.clearCookie('idp_session');
      return res.status(401).json({ error: 'unauthorized', message: 'Session revoked' });
    }

    if (new Date(session.expires_at) < new Date()) {
      await dbPool.query(
        'UPDATE sessions SET revoked = TRUE, revoked_reason = $1 WHERE id = $2',
        ['expired', session.id]
      );
      res.clearCookie('idp_session');
      return res.status(401).json({ error: 'unauthorized', message: 'Session expired' });
    }

    await dbPool.query('UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE id = $1', [session.id]);

    res.json({ email: session.email, role: session.role });
  } catch (err) {
    console.error('[Profile] Fetching central user profile failed in GET /api/me route handler. Possible cause: session lookup database query failed or database connection pool timed out. Details: ', err);
    res.status(500).json({ error: 'server_error', message: 'Internal server error' });
  }
}
