/**
 * Logout Service
 * ----------------
 * Handles session family revocation on logout.
 * Revokes the entire session family, not just the current token.
 * This ensures every rotated token in the lineage (all tabs, all prior rotations)
 * is invalidated in a single UPDATE, preventing use of any previously issued token.
 */
import { hashToken } from '../utils/crypto.js';
import { validateClient } from '../config/clients.js';

/**
 * Processes a logout request: revokes the session family and clears cookies.
 *
 * @param {object} dbPool - PostgreSQL connection pool
 * @param {object} req - Express request object
 * @param {object} res - Express response object
 */
export async function handleLogout(dbPool, req, res) {
  const { idp_session } = req.cookies;
  const redirect_uri = req.body.redirect_uri || req.query.redirect_uri;
  const client_id = req.body.client_id || req.query.client_id;

  if (idp_session) {
    try {
      const sessionHash = hashToken(idp_session);

      // Resolve the session_family_id for the presented token.
      // The token may itself already be rotated (revoked_reason='rotated') —
      // we still need its family_id to revoke the whole chain.
      const lookup = await dbPool.query(
        `SELECT session_family_id FROM sessions WHERE refresh_token_hash = $1`,
        [sessionHash]
      );

      if (lookup.rowCount > 0) {
        const { session_family_id } = lookup.rows[0];

        if (session_family_id) {
          // Revoke every non-revoked token in this family atomically
          const result = await dbPool.query(
            `UPDATE sessions
             SET revoked = TRUE, revoked_reason = 'logout'
             WHERE session_family_id = $1 AND revoked = FALSE`,
            [session_family_id]
          );
          console.log(
            `[Logout] Revoked ${result.rowCount} session(s) in family ${session_family_id}`
          );
        } else {
          // Fallback for legacy rows without a session_family_id (pre-Phase 1)
          await dbPool.query(
            `UPDATE sessions SET revoked = TRUE, revoked_reason = 'logout'
             WHERE refresh_token_hash = $1`,
            [sessionHash]
          );
        }
      }
    } catch (err) {
      console.error('[Logout] Session family-wide revocation failed in POST /logout route handler. Possible cause: database connection error or update query execution failure. Details: ', err.message);
    }
  }

  res.clearCookie('idp_session');

  if (redirect_uri && client_id && validateClient(client_id, redirect_uri)) {
    return res.redirect(redirect_uri);
  }

  res.json({ message: 'Logged out successfully' });
}
