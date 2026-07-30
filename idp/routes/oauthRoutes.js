/**
 * OAuth Routes
 * ---------------
 * POST /oauth/token        — authorization code → JWT exchange
 * GET  /.well-known/jwks.json — JWKS public key endpoint
 * GET  /public-key          — legacy PEM public key endpoint
 */
import { Router } from 'express';
import { handleTokenExchange } from '../services/tokenService.js';
import { getPublicKey, getJwk } from '../utils/jwt.js';

export default function createOauthRoutes(getDbPool, checkDb) {
  const router = Router();

  router.post('/oauth/token', checkDb, (req, res) => {
    handleTokenExchange(getDbPool(), req, res);
  });

  router.get('/.well-known/jwks.json', (req, res) => {
    res.json({ keys: [getJwk()] });
  });

  // Legacy public key endpoint
  router.get('/public-key', (req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    res.send(getPublicKey());
  });

  return router;
}
