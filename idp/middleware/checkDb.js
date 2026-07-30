/**
 * Database Availability Middleware
 * ---------------------------------
 * Returns 503 if the database pool has not yet initialised.
 * Accepts a getter function to decouple from the pool's module location.
 */

export function createCheckDb(getDbPool) {
  return (req, res, next) => {
    if (!getDbPool()) {
      return res.status(503).json({ error: 'database_unavailable', error_description: 'Database is still initializing' });
    }
    next();
  };
}
