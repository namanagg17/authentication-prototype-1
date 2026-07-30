/**
 * Profile Routes
 * ----------------
 * GET /api/me — authenticated user profile lookup
 */
import { Router } from 'express';
import { handleProfile } from '../services/sessionService.js';

export default function createProfileRoutes(getDbPool, checkDb) {
  const router = Router();

  router.get('/api/me', checkDb, (req, res) => {
    handleProfile(getDbPool(), req, res);
  });

  return router;
}
