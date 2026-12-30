import express, { Router } from 'express';
import { z } from 'zod';
import type { Context } from '../context.js';
import { DEMO_CLIENT, readDemoFamily, startDemo } from '../demo.js';
import { noStore, requireSameOrigin } from '../http.js';
import { OAuthError } from '../oauth-error.js';
import { demoPage } from '../demo-page.js';
import { consume, ipKey, RATE_LIMITS } from '../rate-limit.js';
import { refreshTokens } from '../tokens.js';

const tokenBody = z.object({ token: z.string().min(1).max(200) });

export function demoRoutes(context: Context): Router {
  const { db, issuer } = context;
  const router = Router();

  router.get('/demo', (_req, res) => {
    res.send(demoPage());
  });

  router.use('/demo', noStore, requireSameOrigin(issuer), express.json({ limit: '4kb' }));

  router.post('/demo/start', async (req, res) => {
    if (!(await consume(db, RATE_LIMITS.demoPerIp, ipKey(req.ip)))) {
      res.status(429).json({ error: 'too_many_attempts' });
      return;
    }
    const token = await startDemo(db);
    res.json({ token, family: await readDemoFamily(db, token) });
  });

  // The same function the real /token endpoint uses, limited to the demo's own client.
  router.post('/demo/refresh', async (req, res) => {
    if (!(await consume(db, RATE_LIMITS.demoActionPerIp, ipKey(req.ip)))) {
      res.status(429).json({ error: 'too_many_attempts' });
      return;
    }
    const { token } = tokenBody.parse(req.body);
    if (!(await readDemoFamily(db, token))) {
      res.status(404).json({ error: 'demo_expired' });
      return;
    }
    const result = await refreshTokens(context, DEMO_CLIENT, { refreshToken: token, ip: req.ip }).then(
      (tokens) => ({
        status: 200,
        body: { expires_in: tokens.expires_in, refresh_token: tokens.refresh_token },
      }),
      (error: unknown) => {
        if (!(error instanceof OAuthError)) throw error;
        return { status: error.status, body: { error: error.code, error_description: error.message } };
      },
    );
    res.json({ ...result, family: await readDemoFamily(db, token) });
  });

  return router;
}
