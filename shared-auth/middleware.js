/**
 * JWT Verification Middleware
 *
 * This middleware authenticates incoming requests on edge microservices
 * by verifying the service-specific access token stored in the user's cookies.
 *
 * Cryptographic logic:
 *   - Fetches public keys dynamically from the central IDP's JWKS endpoint.
 *   - Verifies the signature using the RS256 algorithm.
 *   - Asserts claims matching 'issuer' (central-idp) and 'audience' (client ID).
 *   - Maps decoded user payload to req.user on success.
 */
import jwt from 'jsonwebtoken';
import jwksClient from 'jwks-rsa';

export function createAuthenticateJWTMiddleware({
  tokenCookieName,
  clientId,
  redirectUri,
  idpPublicUrl,
  idpInternalUrl
}) {
  const client = jwksClient({
    jwksUri: `${idpInternalUrl}/.well-known/jwks.json`,
    cache: true,
    rateLimit: true,
    jwksRequestsPerMinute: 5
  });

  function getKey(header, callback) {
    client.getSigningKey(header.kid, function(err, key) {
      if (err) {
        // JWKS fetch failure: the IDP's key endpoint was unreachable or returned an
        // error. This is a transient infrastructure problem, not a JWT logic error.
        // jwks-rsa already applies internal caching and rate-limiting, so we surface
        // this as 503 (service unavailable) rather than 401 (authentication failure).
        console.error('Error fetching signing key:', err);
        return callback(err, null);
      }
      const signingKey = key.publicKey || key.rsaPublicKey;
      callback(null, signingKey);
    });
  }

  return (req, res, next) => {
    const token = req.cookies[tokenCookieName];

    if (!token) {
      // F10: JWT cookie is completely absent — the user has never authenticated
      // with this service in this browser session, or the cookie was cleared.
      return res.status(401).json({ 
        error: 'unauthorized', 
        message: 'Access token missing',
        loginUrl: `${idpPublicUrl}/?client_id=${clientId}&redirect_uri=${redirectUri}`
      });
    }

    jwt.verify(token, getKey, {
      algorithms: ['RS256'],
      issuer: 'central-idp',
      audience: clientId
    }, (err, decoded) => {
      if (err) {
        // Distinguish JWKS fetch errors from JWT logic errors so the client
        // receives an appropriate signal in each case.
        if (err.name === 'JwksError' || err.name === 'SigningKeyNotFoundError') {
          // F13: Public key could not be retrieved from the IDP JWKS endpoint.
          // This is a transient infrastructure failure — do NOT clear the cookie
          // because the token itself may be valid once the IDP recovers.
          console.error('[Middleware] JWT verification failed in createAuthenticateJWTMiddleware because the IDP public key retrieval from the JWKS endpoint failed. Details: ', err.message);
          return res.status(503).json({
            error: 'jwks_unavailable',
            message: 'Unable to retrieve token signing keys. Please try again shortly.'
          });
        }

        if (err.name === 'TokenExpiredError') {
          // F12: The JWT was structurally valid and correctly signed, but the
          // exp claim is in the past. Clear the stale cookie so the browser
          // is directed back to the IDP to obtain a fresh token.
          console.error('[Middleware] Access token validation failed in createAuthenticateJWTMiddleware because the token claims indicated expiration. Details: ', err.message);
          res.clearCookie(tokenCookieName);
          return res.status(401).json({ 
            error: 'token_expired', 
            message: 'Access token has expired. Please log in again.',
            loginUrl: `${idpPublicUrl}/?client_id=${clientId}&redirect_uri=${redirectUri}`
          });
        }

        // F11: JWT signature is invalid (tampered, wrong key, malformed).
        // Clear the cookie — this token is unrecoverable.
        console.error('[Middleware] Access token verification failed in createAuthenticateJWTMiddleware because of an invalid signature or corrupt claims. Details: ', err.message);
        res.clearCookie(tokenCookieName);
        return res.status(401).json({ 
          error: 'invalid_token', 
          message: 'Access token is invalid.',
          loginUrl: `${idpPublicUrl}/?client_id=${clientId}&redirect_uri=${redirectUri}`
        });
      }
      req.user = decoded;
      next();
    });
  };
}
