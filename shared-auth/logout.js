/**
 * ==========================================================
 * Edge Logout Handler Creator
 * ----------------------------------------------------------
 * Responsibilities:
 *   - Clears the service-specific access token cookie on logout.
 *   - Returns a structured login redirect endpoint pointing to the Central IDP.
 * ==========================================================
 */

/**
 * Creates an Express request handler for service logouts.
 *
 * Purpose:
 *   Clears local cookies and delegates central revocation to the central IDP.
 *
 * Inputs:
 *   - tokenCookieName: String name of the cookie containing the service JWT.
 *   - clientId: OAuth client identifier for redirection checks.
 *   - redirectUri: Target URI to redirect the browser to after logout success.
 *   - idpPublicUrl: Public URL of the central identity provider.
 *
 * Outputs:
 *   - Returns a standard middleware function: (req, res) => void.
 */
export function createLogoutHandler({
  tokenCookieName,
  clientId,
  redirectUri,
  idpPublicUrl
}) {
  return (req, res) => {
    res.clearCookie(tokenCookieName);
    res.json({
      logoutUrl: `${idpPublicUrl}/logout?client_id=${clientId}&redirect_uri=${redirectUri}`
    });
  };
}
