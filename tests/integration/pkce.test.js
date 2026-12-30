/**
 * integration/pkce.test.js
 *
 * Integration tests for mandatory OAuth 2.0 PKCE (S256) implementation.
 */
import { createTestPool, seedUser, cleanupAllTestData, generatePKCE, IDP_URL } from '../helpers.js';
import crypto from 'crypto';

let pool;

beforeAll(async () => {
  pool = createTestPool();
});

afterAll(async () => {
  await cleanupAllTestData(pool);
  await pool.end();
});

describe('PKCE S256 Authorization Code Flow (Integration)', () => {
  const email = 'free@email.com';
  const password = 'password123';
  const clientId = 'shopping';
  const redirectUri = 'http://localhost:3001/auth/callback';

  test('1. Valid end-to-end authorization-code login with S256 PKCE', async () => {
    const { codeVerifier, codeChallenge, codeChallengeMethod } = generatePKCE();
    const state = crypto.randomBytes(16).toString('hex');

    // Step 1: Login & obtain code with PKCE challenge
    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod
      }),
      redirect: 'manual'
    });

    expect(loginRes.status).toBe(200);
    const loginData = await loginRes.json();
    expect(loginData.success).toBe(true);
    expect(loginData.code).toBeTruthy();
    expect(loginData.state).toBe(state);

    // Step 2: Exchange code with matching code_verifier
    const tokenRes = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: loginData.code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier
      })
    });

    expect(tokenRes.status).toBe(200);
    const tokenData = await tokenRes.json();
    expect(tokenData.access_token).toBeTruthy();
    expect(tokenData.id_token).toBeTruthy();
    expect(tokenData.token_type).toBe('Bearer');
  });

  test('2. Missing code_challenge at login is rejected (400 invalid_request)', async () => {
    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri
        // missing code_challenge
      })
    });

    expect(loginRes.status).toBe(400);
    const body = await loginRes.json();
    expect(body.error).toBe('invalid_request');
    expect(body.error_description).toMatch(/code_challenge is required/i);
  });

  test('3. code_challenge_method=plain is rejected (400 invalid_request)', async () => {
    const { codeVerifier } = generatePKCE();
    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeVerifier,
        code_challenge_method: 'plain'
      })
    });

    expect(loginRes.status).toBe(400);
    const body = await loginRes.json();
    expect(body.error).toBe('invalid_request');
    expect(body.error_description).toMatch(/only S256 is supported/i);
  });

  test('4. Missing code_verifier during token exchange is rejected (400 invalid_request)', async () => {
    const { codeChallenge, codeChallengeMethod } = generatePKCE();
    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod
      })
    });

    const { code } = await loginRes.json();

    const tokenRes = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        client_id: clientId,
        redirect_uri: redirectUri
        // missing code_verifier
      })
    });

    expect(tokenRes.status).toBe(400);
    const body = await tokenRes.json();
    expect(body.error).toBe('invalid_request');
    expect(body.error_description).toMatch(/code_verifier is required/i);
  });

  test('5. Mismatched code_verifier during token exchange is rejected (400 invalid_grant) and code is consumed', async () => {
    const { codeChallenge, codeChallengeMethod } = generatePKCE();
    const wrongVerifier = crypto.randomBytes(32).toString('base64url');

    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod
      })
    });

    const { code } = await loginRes.json();

    // First exchange attempt with wrong verifier -> fails and consumes code
    const tokenRes1 = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: wrongVerifier
      })
    });

    expect(tokenRes1.status).toBe(400);
    const body1 = await tokenRes1.json();
    expect(body1.error).toBe('invalid_grant');

    // Second exchange attempt with correct verifier -> fails because code was consumed on first failed attempt
    const tokenRes2 = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: generatePKCE().codeVerifier
      })
    });

    expect(tokenRes2.status).toBe(400);
    const body2 = await tokenRes2.json();
    expect(body2.error).toBe('invalid_grant');
  });

  test('6. Reused authorization code is rejected', async () => {
    const { codeVerifier, codeChallenge, codeChallengeMethod } = generatePKCE();

    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod
      })
    });

    const { code } = await loginRes.json();

    // First exchange -> succeeds
    const res1 = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier
      })
    });
    expect(res1.status).toBe(200);

    // Second exchange -> fails (code already deleted)
    const res2 = await fetch(`${IDP_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier
      })
    });
    expect(res2.status).toBe(400);
    const body2 = await res2.json();
    expect(body2.error).toBe('invalid_grant');
  });

  test('7. /api/check-session mandates code_challenge when requesting auth code', async () => {
    const loginRes = await fetch(`${IDP_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password })
    });
    const setCookie = loginRes.headers.get('set-cookie') || '';
    const match = setCookie.match(/idp_session=([^;]+)/);
    const sessionToken = match ? match[1] : '';

    const checkRes = await fetch(`${IDP_URL}/api/check-session?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}`, {
      headers: { Cookie: `idp_session=${sessionToken}` }
    });

    expect(checkRes.status).toBe(400);
    const body = await checkRes.json();
    expect(body.error).toBe('invalid_request');
    expect(body.error_description).toMatch(/code_challenge is required/i);
  });
});
