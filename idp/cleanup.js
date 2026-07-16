/**
 * ==========================================================
 * Database Maintenance / Cleanup Worker
 * ----------------------------------------------------------
 * Responsibilities:
 *   - Runs periodically in the background (every 15 minutes).
 *   - Purges expired sessions (`expires_at < NOW()`).
 *   - Purges unused/expired auth codes (`expires_at < NOW()`).
 *
 * This background worker is designed for clean lifecycle hygiene
 * and runs safely without interrupting the main application threads.
 * ==========================================================
 */

const CLEANUP_INTERVAL_MS = 15 * 60 * 1000; // 15 minutes

/**
 * Starts the database cleanup interval worker.
 *
 * Purpose:
 *   Registers the periodic database cleanup tasks.
 *
 * Inputs:
 *   - pool: Database connection pool instance.
 *
 * Outputs:
 *   - None. Sets active node interval worker thread in background.
 */
export function startCleanupWorker(pool) {
  async function runCleanup() {
    try {
      const sessionResult = await pool.query(
        'DELETE FROM sessions WHERE expires_at < NOW()'
      );
      console.log(`[Cleanup] Deleted ${sessionResult.rowCount} expired session(s).`);
    } catch (err) {
      console.error('[Cleanup] Error deleting expired sessions:', err.message);
    }

    try {
      const codeResult = await pool.query(
        'DELETE FROM auth_codes WHERE expires_at < NOW()'
      );
      console.log(`[Cleanup] Deleted ${codeResult.rowCount} expired auth code(s).`);
    } catch (err) {
      console.error('[Cleanup] Error deleting expired auth codes:', err.message);
    }
  }

  // Delay the first run by the full interval so startup is not interrupted.
  const intervalId = setInterval(runCleanup, CLEANUP_INTERVAL_MS);

  // Allow the Node.js process to exit cleanly even if this interval is active.
  if (intervalId.unref) {
    intervalId.unref();
  }

  console.log(`[Cleanup] Worker started. Runs every ${CLEANUP_INTERVAL_MS / 60000} minutes.`);
}
