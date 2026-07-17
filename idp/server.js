/**
 * ==========================================================
 * Identity Provider (IDP) Server
 * ----------------------------------------------------------
 * Responsibilities:
 *   - User Authentication (form credentials verification)
 *   - Central Session Creation (HttpOnly idp_session cookies)
 *   - Refresh Token Rotation (RTR) (concurrency-safe tokens)
 *   - OAuth2 Authorization Code Flow (issuing short-lived codes)
 *   - RS256 JWT Token Issuance & JWKS key publishing
 *   - Session Family management & replay breach containment
 *
 * This server acts as the central Identity & Access Management (IAM)
 * provider for all edge services in the monorepo.
 * ==========================================================
 */
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import dotenv from 'dotenv';
import { initializeDatabase } from './db.js';
import { startCleanupWorker } from './cleanup.js';
import http from 'http';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;

const allowedOrigins = process.env.CORS_ORIGINS 
  ? process.env.CORS_ORIGINS.split(',')
  : [
      'http://localhost:3000', 'https://localhost:3000',
      'http://localhost:3001', 'https://localhost:3001',
      'http://localhost:3002', 'https://localhost:3002',
      'http://localhost:3003', 'https://localhost:3003'
    ];

app.use(cors({
  origin: allowedOrigins,
  credentials: true
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// =============================================================================
// SECTION 1: CRYPTOGRAPHIC SIGNING SETUP (RS256)
// =============================================================================
let privateKey;
let publicKey;
let jwk;

function loadOrGenerateKeys() {
  const keysDir = path.join(__dirname, 'keys');
  if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true });
  }
  const privateKeyPath = path.join(keysDir, 'private.pem');
  const publicKeyPath = path.join(keysDir, 'public.pem');

  if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
    console.log('Loading existing RSA key pair...');
    privateKey = fs.readFileSync(privateKeyPath, 'utf8');
    publicKey = fs.readFileSync(publicKeyPath, 'utf8');
  } else {
    console.log('Keys do not exist. Generating 2048-bit RSA key pair...');
    const keys = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    privateKey = keys.privateKey;
    publicKey = keys.publicKey;
    fs.writeFileSync(privateKeyPath, privateKey);
    fs.writeFileSync(publicKeyPath, publicKey);
  }

  // Create JWK for JWKS endpoint
  const pubKeyObject = crypto.createPublicKey(publicKey);
  jwk = pubKeyObject.export({ format: 'jwk' });
  jwk.kid = 'prototype1-key-1';
  jwk.use = 'sig';
  jwk.alg = 'RS256';
}

// =============================================================================
// SECTION 2: CLIENT REGISTRY & SECURITY VALIDATION
// =============================================================================
const allowedClients = {
  'prime': [
    'http://localhost:3002/auth/callback', 'https://localhost:3002/auth/callback',
    'http://localhost:3002', 'https://localhost:3002'
  ],
  'music': [
    'http://localhost:3003/auth/callback', 'https://localhost:3003/auth/callback',
    'http://localhost:3003', 'https://localhost:3003'
  ],
  'shopping': [
    'http://localhost:3001/auth/callback', 'https://localhost:3001/auth/callback',
    'http://localhost:3001', 'https://localhost:3001'
  ]
};

function validateClient(client_id, redirect_uri) {
  if (!client_id || !allowedClients[client_id]) return false;
  return allowedClients[client_id].includes(redirect_uri);
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// RTR Phase 2 constants
const GRACE_PERIOD_SECONDS = 15;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEVICE_COOKIE_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days
const ACCESS_TOKEN_TTL_SECONDS = 900; // 15 minutes (900 seconds)
const ID_TOKEN_TTL_SECONDS = 3600; // 1 hour (3600 seconds)

const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';

// Shared options for every idp_session HttpOnly cookie write
const IDP_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: 'lax',
  path: '/',
  maxAge: SESSION_TTL_MS
};

// Options for device identifier cookie
const DEVICE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: 'lax',
  path: '/',
  maxAge: DEVICE_COOKIE_TTL_MS
};

// =============================================================================
// SECTION 3: DATABASE POOL & INITIALIZATION
// =============================================================================
let dbPool;

// Start Server
async function startServer() {
  loadOrGenerateKeys();
  
  try {
    dbPool = await initializeDatabase();
    startCleanupWorker(dbPool);
  } catch (err) {
    console.error('Failed to initialize database. Retrying on requests...', err);
  }

  // Switching to standard HTTP instead of HTTPS to resolve docker-compose mismatch
  http.createServer(app).listen(PORT, () => {
    console.log(`Identity Provider running at http://localhost:${PORT}`);
  });
}

// Middleware to ensure DB pool is available
const checkDb = (req, res, next) => {
  if (!dbPool) {
    return res.status(503).json({ error: 'database_unavailable', error_description: 'Database is still initializing' });
  }
  next();
};

// =============================================================================
// SECTION 5: HTTP ROUTE HANDLERS & API ENDPOINTS
// =============================================================================

app.get('/.well-known/jwks.json', (req, res) => {
  res.json({ keys: [jwk] });
});

// Legacy public key endpoint
app.get('/public-key', (req, res) => {
  res.setHeader('Content-Type', 'text/plain');
  res.send(publicKey);
});

async function createAuthCode(userId, clientId, redirectUri) {
  const code = crypto.randomBytes(20).toString('hex');
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + AUTH_CODE_TTL_MS); // 5 mins
  
  await dbPool.query(
    'INSERT INTO auth_codes (code_hash, user_id, client_id, redirect_uri, expires_at) VALUES ($1, $2, $3, $4, $5)',
    [codeHash, userId, clientId, redirectUri, expiresAt]
  );
  return code;
}

// =============================================================================
// SECTION 4: REFRESH TOKEN ROTATION (RTR) CORE TRANSACTION LOGIC
// =============================================================================
/**
 * Core RTR Rotation Transaction Handler.
 *
 * Purpose:
 *   Performs an atomic refresh token rotation check. Validates the presented
 *   token, handles the 15-second grace period for concurrent browser tabs, detects
 *   replay attacks (token reuse), and executes rotation if the token is valid.
 *
 * Inputs:
 *   - sessionHash: SHA-256 hex string of the presented idp_session token.
 *   - req: Express request object (used to read headers/cookies).
 *
 * Outputs:
 *   - Returns a result object indicating authentication state, error reason, or
 *     new token details (e.g. { authenticated: true, newToken, user }).
 *
 * Side Effects:
 *   - Updates the matched session database row (marking it as revoked/rotated).
 *   - Inserts a new session record into the database for the active rotated session.
 *   - Revokes the entire session family chain if a replay breach is detected.
 *
 * Security Considerations:
 *   - Transaction Isolation: Runs inside a SQL transaction (BEGIN/COMMIT/ROLLBACK)
 *     using PostgreSQL row-locking ('FOR UPDATE') on the target session row.
 *     This serializes concurrent requests and prevents race conditions between multiple tabs.
 *   - Grace Window: If a recently rotated token (revoked_reason = 'rotated') is
 *     presented within 15 seconds, it serves the already-created child session
 *     without rotating again, preventing false-positive lockouts.
 *   - Breach Containment: Any reuse of a rotated token beyond the 15-second grace
 *     window triggers family-wide revocation, immediately blocking the attacker and the victim.
 */
async function rotateSession(sessionHash, req) {
  const client = await dbPool.connect();
  try {
    await client.query('BEGIN');

    // Lock the session row for the duration of this transaction.
    // Concurrent refreshes of the same token queue here (FOR UPDATE, not SKIP LOCKED),
    // so Tab B will see the rotated state set by Tab A after Tab A commits.
    const sessionResult = await client.query(
      `SELECT
         s.id, s.user_id, s.device_id,
         s.expires_at, s.revoked, s.revoked_reason, s.session_family_id,
         EXTRACT(EPOCH FROM (NOW() - s.rotated_at)) AS seconds_since_rotation,
         u.email, u.role
       FROM sessions s
       JOIN users u ON s.user_id = u.id
       WHERE s.refresh_token_hash = $1
       FOR UPDATE`,
      [sessionHash]
    );

    if (sessionResult.rowCount === 0) {
      await client.query('ROLLBACK');
      return { authenticated: false, reason: 'session_not_found' };
    }

    const session = sessionResult.rows[0];

    // ── Revoked token path ────────────────────────────────────────────────
    if (session.revoked) {
      if (session.revoked_reason === 'rotated') {
        const elapsed = parseFloat(session.seconds_since_rotation);

        if (elapsed < GRACE_PERIOD_SECONDS) {
          // Grace period: a concurrent request already rotated this token.
          // Find the child session it produced and return that user context.
          // We do NOT rotate again — no new cookie is needed (see comment below).
          const childResult = await client.query(
            `SELECT s.id, s.user_id, s.session_family_id,
                    u.email, u.role
             FROM sessions s
             JOIN users u ON s.user_id = u.id
             WHERE s.parent_id = $1 AND s.revoked = FALSE
             LIMIT 1`,
            [session.id]
          );

          await client.query('ROLLBACK');

          if (childResult.rowCount === 0) {
            // Child was also revoked (e.g., logout fired between Tab A and Tab B)
            return { authenticated: false, reason: 'session_revoked' };
          }

          const child = childResult.rows[0];
          console.log(
            `[RTR] Grace period: session ${session.id} rotated ` +
            `${elapsed.toFixed(2)}s ago — serving child ${child.id}`
          );
          return {
            authenticated: true,
            isGracePeriod: true,
            user: { id: child.user_id, email: child.email, role: child.role }
          };
        }

        // Grace window expired — treat as replay attack.
        // Revoke the entire session family to contain the breach.
        console.warn(
          `[RTR][SECURITY] Replay attack detected. ` +
          `family=${session.session_family_id} ` +
          `token=${session.id} elapsed=${elapsed.toFixed(2)}s`
        );
        await client.query(
          `UPDATE sessions
           SET revoked = TRUE, revoked_reason = 'replay_attack_detected'
           WHERE session_family_id = $1`,
          [session.session_family_id]
        );
        await client.query('COMMIT');
        return { authenticated: false, reason: 'replay_attack_detected', securityAlert: true };
      }

      // Revoked for any other reason (logout, expired, previous replay, etc.)
      await client.query('ROLLBACK');
      return { authenticated: false, reason: 'session_revoked' };
    }

    // ── Expired token path ────────────────────────────────────────────────
    if (new Date(session.expires_at) < new Date()) {
      await client.query(
        `UPDATE sessions SET revoked = TRUE, revoked_reason = 'expired' WHERE id = $1`,
        [session.id]
      );
      await client.query('COMMIT');
      return { authenticated: false, reason: 'session_expired' };
    }

    // ── Valid token: rotate ───────────────────────────────────────────────
    const newToken = crypto.randomBytes(40).toString('hex');
    const newHash = hashToken(newToken);
    const newExpiresAt = new Date(Date.now() + SESSION_TTL_MS);
    // Prefer the persistent device_id cookie; fall back to what was stored at login
    const deviceId = req.cookies.device_id || session.device_id;
    const ipAddress = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || '';

    // 1. Mark the old row as rotated — row is kept permanently for forensics
    await client.query(
      `UPDATE sessions
       SET revoked = TRUE,
           revoked_reason = 'rotated',
           rotated_at = CURRENT_TIMESTAMP
       WHERE id = $1`,
      [session.id]
    );

    // 2. Insert the new session row, inheriting the same family lineage
    await client.query(
      `INSERT INTO sessions
         (user_id, refresh_token_hash, device_id, ip_address, user_agent,
          expires_at, session_family_id, parent_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        session.user_id, newHash, deviceId, ipAddress, userAgent,
        newExpiresAt, session.session_family_id, session.id
      ]
    );

    await client.query('COMMIT');

    console.log(
      `[RTR] Rotated session ${session.id} → new token. ` +
      `family=${session.session_family_id}`
    );

    return {
      authenticated: true,
      isGracePeriod: false,
      newToken,
      user: { id: session.user_id, email: session.email, role: session.role }
    };

  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) { /* suppress rollback error */ }
    throw err;
  } finally {
    client.release();
  }
}

// Check if there is an active session — also performs Refresh Token Rotation (RTR).
//
// On every successful validation the current refresh token is atomically rotated:
// the old session row is revoked in place (never deleted) and a new session row
// is inserted. The new plaintext token is returned to the browser as a fresh
// idp_session HttpOnly cookie.
//
// Special cases handled by rotateSession():
//   Grace period  — concurrent tab presented the just-rotated token within 15 s.
//                   Returns authenticated: true without issuing a new cookie
//                   (we do not have the new token plaintext to send).
//   Replay attack — rotated token reused after 15 s. Entire session family revoked.
app.get('/api/check-session', checkDb, async (req, res) => {
  const { idp_session } = req.cookies;
  if (!idp_session) {
    return res.json({ authenticated: false });
  }

  try {
    const sessionHash = hashToken(idp_session);
    const rotation = await rotateSession(sessionHash, req);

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
    const { client_id, redirect_uri, state } = req.query;
    let code = null;
    let stateParam = null;

    if (client_id && redirect_uri) {
      if (!validateClient(client_id, redirect_uri)) {
        return res.status(400).json({ error: 'invalid_request', message: 'Invalid client_id or redirect_uri' });
      }
      code = await createAuthCode(rotation.user.id, client_id, redirect_uri);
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
});

// Handle Login Credentials Form submission
app.post('/api/login', checkDb, async (req, res) => {
  const { email, password, client_id, redirect_uri, state } = req.body;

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
    let deviceId = req.cookies.device_id;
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
      code = await createAuthCode(user.id, client_id, redirect_uri);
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
});

// OAuth2 Token Exchange endpoint
app.post('/oauth/token', checkDb, async (req, res) => {
  const { code, client_id, redirect_uri } = req.body;

  if (!code || !client_id || !redirect_uri) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Code, client_id, and redirect_uri are required' });
  }

  const client = await dbPool.connect();
  try {
    await client.query('BEGIN');
    const codeHash = hashToken(code);

    // Retrieve and lock the code row to prevent race conditions
    const result = await client.query(
      `SELECT ac.user_id, u.email, u.role, ac.expires_at, ac.client_id, ac.redirect_uri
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

    // Validate code parameters BEFORE deletion
    if (new Date(codeData.expires_at) < new Date() || codeData.client_id !== client_id || codeData.redirect_uri !== redirect_uri) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code expired or mismatched client' });
    }

    // Success: Consume code (single-use enforcement)
    await client.query('DELETE FROM auth_codes WHERE code_hash = $1', [codeHash]);
    await client.query('COMMIT');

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
});

// Central Profile endpoint
app.get('/api/me', checkDb, async (req, res) => {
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
});

// Central Logout
// Revokes the entire session family, not just the current token.
// This ensures every rotated token in the lineage (all tabs, all prior rotations)
// is invalidated in a single UPDATE, preventing use of any previously issued token.
app.post('/logout', checkDb, async (req, res) => {
  const { idp_session } = req.cookies;
  const redirect_uri = req.body.redirect_uri || req.query.redirect_uri;
  const client_id = req.body.client_id || req.query.client_id;

  if (idp_session) {
    try {
      const sessionHash = hashToken(idp_session);

      // Resolve the session_family_id for the presented token.
      // The token may itself already be rotated (revoked_reason='rotated') —
      // we still need its family_id to revoke the whole chain.
      const lookup = await dbPool.query(
        `SELECT session_family_id FROM sessions WHERE refresh_token_hash = $1`,
        [sessionHash]
      );

      if (lookup.rowCount > 0) {
        const { session_family_id } = lookup.rows[0];

        if (session_family_id) {
          // Revoke every non-revoked token in this family atomically
          const result = await dbPool.query(
            `UPDATE sessions
             SET revoked = TRUE, revoked_reason = 'logout'
             WHERE session_family_id = $1 AND revoked = FALSE`,
            [session_family_id]
          );
          console.log(
            `[Logout] Revoked ${result.rowCount} session(s) in family ${session_family_id}`
          );
        } else {
          // Fallback for legacy rows without a session_family_id (pre-Phase 1)
          await dbPool.query(
            `UPDATE sessions SET revoked = TRUE, revoked_reason = 'logout'
             WHERE refresh_token_hash = $1`,
            [sessionHash]
          );
        }
      }
    } catch (err) {
      console.error('[Logout] Session family-wide revocation failed in POST /logout route handler. Possible cause: database connection error or update query execution failure. Details: ', err.message);
    }
  }

  res.clearCookie('idp_session');

  if (redirect_uri && client_id && validateClient(client_id, redirect_uri)) {
    return res.redirect(redirect_uri);
  }

  res.json({ message: 'Logged out successfully' });
});


// Serve frontend build files in production mode
const distPath = path.join(__dirname, 'frontend/dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send('Identity Provider server running.');
  });
}

startServer();
