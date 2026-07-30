/**
 * Cookie Configuration
 * ---------------------
 * Shared option objects for the two HttpOnly cookies issued by the IDP:
 *   - idp_session  (refresh token, 7-day TTL)
 *   - device_id    (persistent device fingerprint, 365-day TTL)
 */
import { COOKIE_SECURE, SESSION_TTL_MS, DEVICE_COOKIE_TTL_MS } from './env.js';

// Shared options for every idp_session HttpOnly cookie write
export const IDP_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: 'lax',
  path: '/',
  maxAge: SESSION_TTL_MS
};

// Options for device identifier cookie
export const DEVICE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: 'lax',
  path: '/',
  maxAge: DEVICE_COOKIE_TTL_MS
};
