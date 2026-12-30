/**
 * unit/pkce.test.js
 *
 * Unit tests for PKCE generator and verification utilities in shared-auth/pkce.js.
 */
import { generateCodeVerifier, deriveCodeChallenge, verifyCodeChallenge } from '../../shared-auth/pkce.js';
import crypto from 'crypto';

describe('PKCE Utility (shared-auth/pkce.js)', () => {
  describe('generateCodeVerifier', () => {
    test('generates a 43-character URL-safe string', () => {
      const verifier = generateCodeVerifier();
      expect(typeof verifier).toBe('string');
      expect(verifier.length).toBe(43);
      // URL-safe characters: A-Z, a-z, 0-9, -, _, ., ~
      expect(verifier).toMatch(/^[A-Za-z0-9_\-.~]+$/);
    });

    test('generates unique verifiers on successive calls', () => {
      const v1 = generateCodeVerifier();
      const v2 = generateCodeVerifier();
      expect(v1).not.toBe(v2);
    });
  });

  describe('deriveCodeChallenge', () => {
    test('derives correct S256 base64url challenge without padding', () => {
      // Deterministic test vector
      const testVerifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
      
      // Expected formula: Base64URL(SHA256(ASCII(verifier)))
      const expectedChallenge = crypto
        .createHash('sha256')
        .update(testVerifier, 'ascii')
        .digest('base64url');

      const challenge = deriveCodeChallenge(testVerifier);
      expect(challenge).toBe(expectedChallenge);
      expect(challenge).not.toContain('=');
      expect(challenge).not.toContain('+');
      expect(challenge).not.toContain('/');
    });

    test('throws TypeError on empty or non-string input', () => {
      expect(() => deriveCodeChallenge(null)).toThrow(TypeError);
      expect(() => deriveCodeChallenge('')).toThrow(TypeError);
      expect(() => deriveCodeChallenge(123)).toThrow(TypeError);
    });
  });

  describe('verifyCodeChallenge', () => {
    test('successfully verifies matching S256 verifier and challenge', () => {
      const verifier = generateCodeVerifier();
      const challenge = deriveCodeChallenge(verifier);

      const isValid = verifyCodeChallenge(verifier, challenge, 'S256');
      expect(isValid).toBe(true);
    });

    test('rejects mismatched verifier', () => {
      const verifier1 = generateCodeVerifier();
      const verifier2 = generateCodeVerifier();
      const challenge1 = deriveCodeChallenge(verifier1);

      const isValid = verifyCodeChallenge(verifier2, challenge1, 'S256');
      expect(isValid).toBe(false);
    });

    test('rejects code_challenge_method=plain', () => {
      const verifier = generateCodeVerifier();
      // Even if challenge matches verifier string (plain mode), verifyCodeChallenge must reject
      const isValid = verifyCodeChallenge(verifier, verifier, 'plain');
      expect(isValid).toBe(false);
    });

    test('rejects unsupported code_challenge_method', () => {
      const verifier = generateCodeVerifier();
      const challenge = deriveCodeChallenge(verifier);

      expect(verifyCodeChallenge(verifier, challenge, 'S512')).toBe(false);
      expect(verifyCodeChallenge(verifier, challenge, '')).toBe(false);
    });

    test('handles invalid, empty, or non-string parameters safely without throwing', () => {
      expect(verifyCodeChallenge(null, 'challenge', 'S256')).toBe(false);
      expect(verifyCodeChallenge('verifier', null, 'S256')).toBe(false);
      expect(verifyCodeChallenge('', '', 'S256')).toBe(false);
    });
  });
});
