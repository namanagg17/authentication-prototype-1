/**
 * Session Routes
 * ----------------
 * GET  /api/check-session — session validation + RTR + optional SSO code
 * POST /logout            — central logout with family revocation
 */
import { Router } from 'express';
import { handleCheckSession } from '../services/sessionService.js';
import { handleLogout } from '../services/logoutService.js';

export default function createSessionRoutes(getDbPool, checkDb) {
  const router = Router();

  router.get('/api/check-session', checkDb, (req, res) => {
    handleCheckSession(getDbPool(), req, res);
  });

  router.post('/logout', checkDb, (req, res) => {
    handleLogout(getDbPool(), req, res);
  });

  router.get('/logout', checkDb, (req, res) => {
    handleLogout(getDbPool(), req, res);
  });

  return router;
}
