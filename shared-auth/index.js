/**
 * ==========================================================
 * Shared Authentication Library
 * ----------------------------------------------------------
 * Exposes core middleware modules for use by microservices:
 *   - JWT Authentication validation
 *   - OAuth2 Redirect Callback code exchanges
 *   - Local and Central Logout handlers
 * ==========================================================
 */
export { createAuthenticateJWTMiddleware } from './middleware.js';
export { createCallbackHandler } from './oauthCallback.js';
export { createLogoutHandler } from './logout.js';
export { generateCodeVerifier, deriveCodeChallenge, verifyCodeChallenge } from './pkce.js';

