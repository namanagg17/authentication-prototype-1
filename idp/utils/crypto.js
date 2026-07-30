/**
 * Cryptographic Utilities
 * ------------------------
 * Lightweight wrappers around Node.js crypto for token hashing.
 */
import crypto from 'crypto';

export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
