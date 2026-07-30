/**
 * Authentication Routes
 * -----------------------
 * POST /api/login — credential-based authentication
 */
import { Router } from 'express';
import { handleLogin } from '../services/authService.js';

export default function createAuthRoutes(getDbPool, checkDb) {
  const router = Router();

  router.post('/api/login', checkDb, (req, res) => {
    handleLogin(getDbPool(), req, res);
  });

  return router;
}
