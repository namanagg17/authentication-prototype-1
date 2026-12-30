/**
 * PKCE (Proof Key for Code Exchange) Utility Module
 *
 * Implements RFC 7636 S256 PKCE specification:
 *   - code_verifier: cryptographically secure random string, 43-128 characters, URL-safe.
 *   - code_challenge: BASE64URL-ENCODE(SHA-256(ASCII(code_verifier))) with no padding.
 *   - code_challenge_method: strictly 'S256' (plain method is NOT supported).
 */
import crypto from 'crypto';

/**
 * Generates a cryptographically secure random code_verifier string.
 * Uses 32 random bytes which produces a 43-character base64url string.
 *
 * @returns {string} 43-character URL-safe string
 */
export function generateCodeVerifier() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Derives the S256 code_challenge from a code_verifier string.
 * Formula: BASE64URL-ENCODE(SHA-256(ASCII(code_verifier))) without padding.
 *
 * @param {string} verifier - The code_verifier
 * @returns {string} Unpadded base64url encoded SHA-256 hash
 */
export function deriveCodeChallenge(verifier) {
  if (!verifier || typeof verifier !== 'string') {
    throw new TypeError('code_verifier must be a non-empty string');
  }
  return crypto
    .createHash('sha256')
    .update(verifier, 'ascii')
    .digest('base64url');
}

/**
 * Verifies a code_verifier against a stored code_challenge using constant-time comparison.
 * Strictly enforces method === 'S256'.
 *
 * @param {string} verifier - The code_verifier supplied during token exchange
 * @param {string} challenge - The stored code_challenge from authorization request
 * @param {string} method - The code_challenge_method (must be 'S256')
 * @returns {boolean} true if matching and method is S256, false otherwise
 */
export function verifyCodeChallenge(verifier, challenge, method = 'S256') {
  if (method !== 'S256') {
    return false;
  }
  if (!verifier || !challenge || typeof verifier !== 'string' || typeof challenge !== 'string') {
    return false;
  }
  
  try {
    const derived = deriveCodeChallenge(verifier);
    const bufDerived = Buffer.from(derived, 'utf-8');
    const bufChallenge = Buffer.from(challenge, 'utf-8');
    
    if (bufDerived.length !== bufChallenge.length) {
      return false;
    }
    
    return crypto.timingSafeEqual(bufDerived, bufChallenge);
  } catch (err) {
    return false;
  }
}
