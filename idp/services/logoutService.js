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
    let client;
    try {
      client = await dbPool.connect();
      await client.query('BEGIN');
      // Lock the user row, as rotateSession does. Without it, a token created by a
      // rotation in progress would be missed by the UPDATE and stay signed in.
      // The presented token may already be rotated; its family is still revoked.
      const lookup = await client.query(
        `SELECT s.id, s.session_family_id
         FROM sessions s
         JOIN users u ON s.user_id = u.id
         WHERE s.refresh_token_hash = $1
         FOR UPDATE`,
        [hashToken(idp_session)]
      );

      if (lookup.rowCount > 0) {
        // Rows created before families existed have no family ID, only their own.
        const { id, session_family_id } = lookup.rows[0];
        const result = await client.query(
          `UPDATE sessions
           SET revoked = TRUE, revoked_reason = 'logout'
           WHERE (id = $1 OR session_family_id = $2) AND revoked = FALSE`,
          [id, session_family_id]
        );
        console.log(`[Logout] Revoked ${result.rowCount} session(s) in family ${session_family_id}`);
      }
      await client.query('COMMIT');
    } catch (err) {
      console.error('[Logout] Session family-wide revocation failed in POST /logout route handler. Possible cause: database connection error or update query execution failure. Details: ', err.message);
      await client?.query('ROLLBACK').catch(() => {});
    } finally {
      client?.release();
    }
  }

  res.clearCookie('idp_session');

  if (redirect_uri && client_id && validateClient(client_id, redirect_uri)) {
    return res.redirect(redirect_uri);
  }

  res.json({ message: 'Logged out successfully' });
}
