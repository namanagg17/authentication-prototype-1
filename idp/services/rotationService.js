/**
 * Rotation Service — Refresh Token Rotation (RTR) Core Transaction
 * ------------------------------------------------------------------
 * Performs an atomic refresh token rotation check. Validates the presented
 * token, handles the 15-second grace period for concurrent browser tabs,
 * detects replay attacks (token reuse), and executes rotation if the
 * token is valid.
 *
 * Inputs:
 *   - dbPool: PostgreSQL connection pool.
 *   - sessionHash: SHA-256 hex string of the presented idp_session token.
 *   - req: Express request object (used to read headers/cookies).
 *
 * Outputs:
 *   - Returns a result object indicating authentication state, error reason, or
 *     new token details (e.g. { authenticated: true, newToken, user }).
 *
 * Side Effects:
 *   - Updates the matched session database row (marking it as revoked/rotated).
 *   - Inserts a new session record into the database for the active rotated session.
 *   - Revokes the entire session family chain if a replay breach is detected.
 *
 * Security Considerations:
 *   - Transaction Isolation: Runs inside a SQL transaction (BEGIN/COMMIT/ROLLBACK)
 *     using PostgreSQL row-locking ('FOR UPDATE') on the target session row.
 *     This serializes concurrent requests and prevents race conditions between multiple tabs.
 *   - Grace Window: If a recently rotated token (revoked_reason = 'rotated') is
 *     presented within 15 seconds, it serves the already-created child session
 *     without rotating again, preventing false-positive lockouts.
 *   - Breach Containment: Any reuse of a rotated token beyond the 15-second grace
 *     window triggers family-wide revocation, immediately blocking the attacker and the victim.
 */
import crypto from 'crypto';
import { hashToken } from '../utils/crypto.js';
import { GRACE_PERIOD_SECONDS, SESSION_TTL_MS } from '../config/env.js';

export async function rotateSession(dbPool, sessionHash, req) {
  const client = await dbPool.connect();
  try {
    await client.query('BEGIN');

    // Lock the session row for the duration of this transaction.
    // Concurrent refreshes of the same token queue here (FOR UPDATE, not SKIP LOCKED),
    // so Tab B will see the rotated state set by Tab A after Tab A commits.
    const sessionResult = await client.query(
      `SELECT
         s.id, s.user_id, s.device_id,
         s.expires_at, s.revoked, s.revoked_reason, s.session_family_id,
         EXTRACT(EPOCH FROM (NOW() - s.rotated_at)) AS seconds_since_rotation,
         u.email, u.role
       FROM sessions s
       JOIN users u ON s.user_id = u.id
       WHERE s.refresh_token_hash = $1
       FOR UPDATE`,
      [sessionHash]
    );

    if (sessionResult.rowCount === 0) {
      await client.query('ROLLBACK');
      return { authenticated: false, reason: 'session_not_found' };
    }

    const session = sessionResult.rows[0];

    // ── Revoked token path ────────────────────────────────────────────────
    if (session.revoked) {
      if (session.revoked_reason === 'rotated') {
        const elapsed = parseFloat(session.seconds_since_rotation);

        if (elapsed < GRACE_PERIOD_SECONDS) {
          // Grace period: a concurrent request already rotated this token.
          // Find the child session it produced and return that user context.
          // We do NOT rotate again — no new cookie is needed (see comment below).
          const childResult = await client.query(
            `SELECT s.id, s.user_id, s.session_family_id,
                    u.email, u.role
             FROM sessions s
             JOIN users u ON s.user_id = u.id
             WHERE s.parent_id = $1 AND s.revoked = FALSE
             LIMIT 1`,
            [session.id]
          );

          await client.query('ROLLBACK');

          if (childResult.rowCount === 0) {
            // Child was also revoked (e.g., logout fired between Tab A and Tab B)
            return { authenticated: false, reason: 'session_revoked' };
          }

          const child = childResult.rows[0];
          console.log(
            `[RTR] Grace period: session ${session.id} rotated ` +
            `${elapsed.toFixed(2)}s ago — serving child ${child.id}`
          );
          return {
            authenticated: true,
            isGracePeriod: true,
            user: { id: child.user_id, email: child.email, role: child.role }
          };
        }

        // Grace window expired — treat as replay attack.
        // Revoke the entire session family to contain the breach.
        console.warn(
          `[RTR][SECURITY] Replay attack detected. ` +
          `family=${session.session_family_id} ` +
          `token=${session.id} elapsed=${elapsed.toFixed(2)}s`
        );
        await client.query(
          `UPDATE sessions
           SET revoked = TRUE, revoked_reason = 'replay_attack_detected'
           WHERE session_family_id = $1`,
          [session.session_family_id]
        );
        await client.query('COMMIT');
        return { authenticated: false, reason: 'replay_attack_detected', securityAlert: true };
      }

      // Revoked for any other reason (logout, expired, previous replay, etc.)
      await client.query('ROLLBACK');
      return { authenticated: false, reason: 'session_revoked' };
    }

    // ── Expired token path ────────────────────────────────────────────────
    if (new Date(session.expires_at) < new Date()) {
      await client.query(
        `UPDATE sessions SET revoked = TRUE, revoked_reason = 'expired' WHERE id = $1`,
        [session.id]
      );
      await client.query('COMMIT');
      return { authenticated: false, reason: 'session_expired' };
    }

    // ── Valid token: rotate ───────────────────────────────────────────────
    const newToken = crypto.randomBytes(40).toString('hex');
    const newHash = hashToken(newToken);
    const newExpiresAt = new Date(Date.now() + SESSION_TTL_MS);
    // Prefer the persistent device_id cookie; fall back to what was stored at login
    const deviceId = req.cookies.device_id || session.device_id;
    const ipAddress = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || '';

    // 1. Mark the old row as rotated — row is kept permanently for forensics
    await client.query(
      `UPDATE sessions
       SET revoked = TRUE,
           revoked_reason = 'rotated',
           rotated_at = CURRENT_TIMESTAMP
       WHERE id = $1`,
      [session.id]
    );

    // 2. Insert the new session row, inheriting the same family lineage
    await client.query(
      `INSERT INTO sessions
         (user_id, refresh_token_hash, device_id, ip_address, user_agent,
          expires_at, session_family_id, parent_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        session.user_id, newHash, deviceId, ipAddress, userAgent,
        newExpiresAt, session.session_family_id, session.id
      ]
    );

    await client.query('COMMIT');

    console.log(
      `[RTR] Rotated session ${session.id} → new token. ` +
      `family=${session.session_family_id}`
    );

    return {
      authenticated: true,
      isGracePeriod: false,
      newToken,
      user: { id: session.user_id, email: session.email, role: session.role }
    };

  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) { /* suppress rollback error */ }
    throw err;
  } finally {
    client.release();
  }
}
