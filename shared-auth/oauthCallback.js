/**
 * OAuth2 Callback Exchange Handler & Network Retry Queue
 *
 * This module handles the redirect callback from the Central IDP.
 * It intercepts the authorization code and exchanges it for an RS256 access token.
 *
 * Network resilience logic:
 *   - Implements a linear backoff retry queue (3 attempts total) using `retryFetch`.
 *   - Only retries transient infrastructure network errors (ECONNREFUSED, ENOTFOUND, etc.).
 *   - Rejects immediately on IDP application level errors (e.g. invalid grant or code expired)
 *     to prevent authorization code double-consume attempts.
 */
// Network error codes that indicate a transient infrastructure failure.
// These are the only errors where retrying the fetch to the IDP is safe and appropriate.
// F8: fetch() throws a TypeError with an underlying cause when the network is down.
const TRANSIENT_ERROR_CODES = new Set([
  'ECONNREFUSED',  // IDP process is not listening
  'ECONNRESET',    // Connection was forcibly closed mid-flight
  'ETIMEDOUT',     // TCP connection timed out
  'ENOTFOUND',     // DNS resolution failed (service discovery issue in Docker)
  'ECONNABORTED',  // Connection aborted
]);

const MAX_ATTEMPTS = 3;          // 1 initial attempt + 2 retries
const BASE_RETRY_DELAY_MS = 1000; // Linear backoff: 1s before attempt 2, 2s before attempt 3

// Access token configuration
const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes

const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';

const ACCESS_TOKEN_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: 'lax',
  path: '/',
  maxAge: ACCESS_TOKEN_TTL_MS
};

function isTransientNetworkError(err) {
  // fetch() throws a TypeError for network-level failures.
  // The underlying OS error code lives on err.cause.code.
  if (err instanceof TypeError) {
    const code = err.cause?.code;
    return !code || TRANSIENT_ERROR_CODES.has(code);
  }
  return false;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Resilient Network Fetch Wrapper.
 *
 * Purpose:
 *   Wraps standard fetch calls with a linear backoff retry loop to handle transient network
 *   errors.
 *
 * Inputs:
 *   - url: Target URL string to fetch.
 *   - options: Standard request configurations (headers, body, method, etc.).
 *
 * Outputs:
 *   - Returns a Promise resolving to the HTTP Response object.
 *
 * Side Effects:
 *   - Issues standard console warnings during retries and console errors if all attempts fail.
 *
 * Security & Resilience:
 *   - Fail-Fast: Only retries transient infrastructure issues (e.g. DNS failure, connection refused).
 *     If the IDP responds with an HTTP status code (even non-2xx like 400), it returns immediately.
 *     This prevents duplicate code exchange requests where the authorization code is already marked consumed.
 */
async function retryFetch(url, options) {
  let lastErr;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      const response = await fetch(url, options);
      // HTTP-level response received — not a network failure.
      // Return regardless of status code; the caller checks response.ok.
      return response;
    } catch (err) {
      lastErr = err;
      if (!isTransientNetworkError(err)) {
        // Not a transient error (e.g., programming error, non-network TypeError).
        // Fail immediately without retrying.
        throw err;
      }
      if (attempt < MAX_ATTEMPTS) {
        const delay = attempt * BASE_RETRY_DELAY_MS;
        console.warn(
          `[retryFetch] Attempt ${attempt}/${MAX_ATTEMPTS} failed (${err.cause?.code || err.message}). ` +
          `Retrying in ${delay}ms...`
        );
        await sleep(delay);
      }
    }
  }
  // All attempts exhausted.
  console.error(`[retryFetch] All ${MAX_ATTEMPTS} attempts failed. Last error: ${lastErr.message}`);
  throw lastErr;
}

export function createCallbackHandler({
  clientId,
  redirectUri,
  tokenCookieName,
  idpInternalUrl
}) {
  return async (req, res) => {
    const { code, state } = req.query;
    const stateCookieName = `${tokenCookieName}_state`;
    const verifierCookieName = `${tokenCookieName}_verifier`;

    const storedState = req.cookies?.[stateCookieName];
    const storedVerifier = req.cookies?.[verifierCookieName];

    // Clear state and PKCE verifier cookies immediately to prevent replay
    res.clearCookie(stateCookieName);
    res.clearCookie(verifierCookieName);

    if (!state || !storedState || state !== storedState) {
      console.error(`[oauthCallback] OAuth state parameter validation failed. Returned state: ${state || 'none'}, Stored state: ${storedState || 'none'}. Possible CSRF attempt.`);
      return res.status(400).send('OAuth state validation failed. Possible Cross-Site Request Forgery (CSRF) detected.');
    }

    if (!storedVerifier) {
      console.error(`[oauthCallback] PKCE code_verifier cookie validation failed for client_id: ${clientId}. Code verifier missing or expired.`);
      return res.status(400).send('PKCE verification failed: missing code_verifier.');
    }

    // F7: Authorization code is missing from the callback query string.
    // This is a logical error — retrying is not appropriate.
    if (!code) {
      return res.status(400).send('Authorization code is missing');
    }

    try {
      console.log('Exchanging code with IdP...');
      // Use retryFetch instead of fetch to handle transient IDP network failures (F8).
      const tokenRes = await retryFetch(`${idpInternalUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          code,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_verifier: storedVerifier
        })
      });

      const tokenData = await tokenRes.json();

      if (!tokenRes.ok) {
        // F9: The IDP returned a non-2xx response (invalid_grant, code expired, etc.).
        // This is a logical rejection — do NOT retry. The authorization code may have
        // been consumed. Return 400 with the IDP's error description.
        console.error(`[oauthCallback] Token exchange rejected by central IDP in createCallbackHandler (client_id: ${clientId}). Possible cause: authorization code already consumed, expired, or redirect_uri mismatch. Details: `, tokenData.error_description || tokenData.error);
        return res.status(400).send(
          `Token exchange failed: ${tokenData.error_description || tokenData.error || 'Unknown error'}`
        );
      }

      const { access_token } = tokenData;

      res.cookie(tokenCookieName, access_token, ACCESS_TOKEN_COOKIE_OPTIONS);

      console.log('Token successfully exchanged and cookie set.');
      res.redirect('/');
    } catch (err) {
      // F8 (retry exhausted): Network-level failure persisted after all retry attempts.
      // Return 503 so the browser can surface a meaningful "service unavailable" page
      // rather than a generic 500. This does NOT clear the idp_session cookie — the
      // user's IDP session is still valid; only the exchange leg failed transiently.
      console.error(`[oauthCallback] Authorization code backchannel exchange failed in createCallbackHandler (client_id: ${clientId}) after exhausting all network retry attempts. Possible cause: Central IDP service is offline, or DNS lookup failed within the Docker subnet. Details: `, err.message);
      res.status(503).send('Identity provider temporarily unavailable. Please try again shortly.');
    }
  };
}
