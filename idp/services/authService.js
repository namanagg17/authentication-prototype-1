/**
 * Auth Service
 * -------------
 * Handles user authentication: credential verification and session creation.
 */
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { hashToken } from '../utils/crypto.js';
import { SESSION_TTL_MS } from '../config/env.js';
import { validateClient } from '../config/clients.js';
import { IDP_COOKIE_OPTIONS, DEVICE_COOKIE_OPTIONS } from '../config/cookieConfig.js';
import { createAuthCode } from './oauthService.js';

/**
 * Processes a login request: verifies credentials, creates a session,
 * sets cookies, and optionally issues an OAuth authorization code.
 *
 * @param {object} dbPool - PostgreSQL connection pool
 * @param {object} req - Express request object
 * @param {object} res - Express response object
 */
export async function handleLogin(dbPool, req, res) {
  const { email, password, client_id, redirect_uri, state, code_challenge, code_challenge_method } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'invalid_request', message: 'Email and password are required' });
  }

  try {
    const result = await dbPool.query('SELECT * FROM users WHERE email = $1', [email]);
    if (result.rowCount === 0) {
      return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid email or password' });
    }

    const user = result.rows[0];
    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch) {
      return res.status(401).json({ error: 'invalid_credentials', message: 'Invalid email or password' });
    }

    const refreshToken = crypto.randomBytes(40).toString('hex');
    const refreshHash = hashToken(refreshToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

    // Persistent device_id: reuse existing cookie value or generate a new one.
    // A stable device fingerprint is required for RTR family tracking in Phase 2.
    let deviceId = req.cookies?.device_id;
    const isNewDevice = !deviceId;
    if (isNewDevice) {
      deviceId = crypto.randomUUID();
    }
    const ipAddress = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || '';

    await dbPool.query(
      `INSERT INTO sessions
         (user_id, refresh_token_hash, device_id, ip_address, user_agent, expires_at, session_family_id)
       VALUES ($1, $2, $3, $4, $5, $6, gen_random_uuid())`,
      [user.id, refreshHash, deviceId, ipAddress, userAgent, expiresAt]
    );

    res.cookie('idp_session', refreshToken, IDP_COOKIE_OPTIONS);

    // Set (or refresh) the persistent device_id cookie on first login from this device.
    if (isNewDevice) {
      res.cookie('device_id', deviceId, DEVICE_COOKIE_OPTIONS);
    }

    let code = null;
    let stateParam = null;
    if (client_id && redirect_uri) {
      if (!validateClient(client_id, redirect_uri)) {
        return res.status(400).json({ error: 'invalid_request', message: 'Invalid client or redirect' });
      }
      if (!code_challenge) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'PKCE code_challenge is required' });
      }
      const challengeMethod = code_challenge_method || 'S256';
      if (challengeMethod !== 'S256') {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Transform algorithm not supported. Only S256 is supported.' });
      }
      code = await createAuthCode(dbPool, user.id, client_id, redirect_uri, code_challenge, challengeMethod);
      if (state) stateParam = state;
    }

    res.json({
      success: true,
      user: { id: user.id, email: user.email, role: user.role },
      code,
      state: stateParam
    });
  } catch (err) {
    console.error('[Login] User authentication failed in POST /api/login route handler. Possible cause: database query execution failure, connection timeout, or bcrypt verification crash. Details: ', err);
    res.status(500).json({ error: 'server_error', message: 'Internal server error' });
  }
}
