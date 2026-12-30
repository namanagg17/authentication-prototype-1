/**
 * helpers.js — shared test utilities for the Prototype 1 test suite.
 *
 * All helpers are written against the actual codebase. No assumptions are made
 * about features that are not present (e.g., RTR with SELECT FOR UPDATE and
 * family_id do NOT exist in the current server.js — see ARCHITECTURAL NOTES).
 *
 * ARCHITECTURAL NOTES (verified from source):
 * ─────────────────────────────────────────────────────────────────────────────
 * 1. RTR (Refresh Token Rotation with SELECT FOR UPDATE / grace period /
 *    family_id) is NOT implemented. /api/check-session does a plain SELECT.
 *    Tests for RTR are written as "expected failures" to document the gap.
 *
 * 2. CSRF state validation is NOT implemented. The state param is read by
 *    oauthCallback.js but never validated against a stored nonce.
 *    Tests confirm this gap explicitly.
 *
 * 3. The `createAuthCode` function in server.js has a typo: it inserts into
 *    the column `redfirect_uri` (not `redirect_uri`). This is a latent bug
 *    that will surface as a DB error when /api/check-session tries to issue
 *    an auth code. Tests expose this.
 * ─────────────────────────────────────────────────────────────────────────────
 */

import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import bcrypt from 'bcryptjs';

const { Pool } = pg;

// ── Database connection ────────────────────────────────────────────────────────
// Connects to the same unified_auth_db that the IDP uses.
// Requires the IDP to have run initializeDatabase() at least once.
export function createTestPool() {
  return new Pool({
    host: process.env.DB_HOST || 'localhost',
    port: parseInt(process.env.DB_PORT || '5432'),
    user: process.env.DB_USER || process.env.USER || 'postgres',
    password: process.env.DB_PASSWORD || 'postgres',
    database: 'unified_auth_db',
  });
}

// ── Token & PKCE helpers ───────────────────────────────────────────────────────
export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function generateRawToken() {
  return crypto.randomBytes(40).toString('hex');
}

export function generatePKCE() {
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier, 'ascii')
    .digest('base64url');
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256'
  };
}

// ── RSA key pair for JWT signing in unit tests ─────────────────────────────────
// We generate a fresh throwaway key pair per test run so unit tests never
// depend on the IDP's persisted key files.
export function generateTestKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { privateKey, publicKey };
}

// ── JWT signing helpers ────────────────────────────────────────────────────────
export function signJWT(payload, privateKey, options = {}) {
  return jwt.sign(payload, privateKey, {
    algorithm: 'RS256',
    expiresIn: '15m',
    keyid: 'prototype1-key-1',
    // NOTE: Do NOT set `issuer` here — buildJWTPayload already includes `iss`
    // in the payload object. jsonwebtoken throws if issuer appears in both.
    ...options,
  });
}

export function buildJWTPayload(overrides = {}) {
  return {
    sub: crypto.randomUUID(),
    email: 'free@email.com',
    role: 'free',
    iss: 'central-idp',
    aud: 'shopping',
    ...overrides,
  };
}

// ── Database seed / cleanup helpers ───────────────────────────────────────────
export async function seedUser(pool, { email, role } = {}) {
  email = email || `test_${crypto.randomUUID()}@test.com`;
  role = role || 'free';
  const hash = await bcrypt.hash('password123', 10);
  const result = await pool.query(
    'INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id, email, role',
    [email, hash, role]
  );
  return result.rows[0];
}

export async function seedSession(pool, userId, overrides = {}) {
  const rawToken = generateRawToken();
  const tokenHash = hashToken(rawToken);
  const expiresAt = overrides.expiresAt || new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
  const revoked = overrides.revoked !== undefined ? overrides.revoked : false;
  const revokedReason = overrides.revokedReason || null;

  const result = await pool.query(
    `INSERT INTO sessions
       (user_id, refresh_token_hash, expires_at, revoked, revoked_reason)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id`,
    [userId, tokenHash, expiresAt, revoked, revokedReason]
  );
  return { sessionId: result.rows[0].id, rawToken, tokenHash };
}

export async function cleanupTestUser(pool, email) {
  await pool.query('DELETE FROM users WHERE email = $1', [email]);
}

export async function cleanupTestSession(pool, sessionId) {
  await pool.query('DELETE FROM sessions WHERE id = $1', [sessionId]);
}

export async function cleanupAllTestData(pool) {
  // Remove all test users (email contains 'test_' prefix from seedUser)
  await pool.query("DELETE FROM users WHERE email LIKE 'test_%'");
}

// ── Cookie header builder ──────────────────────────────────────────────────────
export function cookieHeader(name, value) {
  return `${name}=${value}`;
}

// ── Sleep ──────────────────────────────────────────────────────────────────────
export function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// ── IDP base URL (local) ───────────────────────────────────────────────────────
export const IDP_URL = process.env.IDP_URL || 'http://localhost:3000';
export const SHOPPING_URL = process.env.SHOPPING_URL || 'http://localhost:3001';
export const PRIME_URL = process.env.PRIME_URL || 'http://localhost:3002';
export const MUSIC_URL = process.env.MUSIC_URL || 'http://localhost:3003';
