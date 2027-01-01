import { fileURLToPath } from 'node:url';
import express, { type ErrorRequestHandler, type Express } from 'express';
import helmet from 'helmet';
import { PUBLIC_DIR } from './assets.js';
import type { Context } from './context.js';
import type { Queryable } from './db.js';
import { privacyPage } from './account-pages.js';
import { currentSession } from './http.js';
import { homePage, messagePage } from './pages.js';
import { accountRoutes } from './routes/account.js';
import { demoRoutes } from './routes/demo.js';
import { loginRoutes } from './routes/login.js';
import { oidcRoutes } from './routes/oidc.js';
import { passkeyRoutes } from './routes/passkeys.js';

const VENDOR_DIR = fileURLToPath(
  new URL('../node_modules/@simplewebauthn/browser/dist/bundle', import.meta.url),
);
const HEALTH_CACHE_MS = 2_000;

// Express and its parsers mark errors caused by the client with a 4xx status.
function clientErrorStatus(error: unknown): number | undefined {
  if (!(error instanceof Error) || !('status' in error)) return undefined;
  const { status } = error;
  return typeof status === 'number' && status >= 400 && status < 500 ? status : undefined;
}

// Express recognises error handlers by their four parameters.
export const handleError: ErrorRequestHandler = (error: unknown, req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  const clientStatus = clientErrorStatus(error);
  if (clientStatus === undefined) console.error('Unhandled request error:', error);
  const status = clientStatus ?? 500;
  if (req.accepts(['json', 'html']) === 'html') {
    res.status(status).send(messagePage('Something went wrong', 'Please go back and try again.'));
    return;
  }
  res.status(status).json({ error: clientStatus ? 'invalid_request' : 'server_error' });
};

/** Asks the database at most once every two seconds, however often it is called. */
function createHealthCheck(db: Pick<Queryable, 'query'>): () => Promise<boolean> {
  let last: { at: number; result: Promise<boolean> } | undefined;
  return () => {
    if (!last || Date.now() - last.at > HEALTH_CACHE_MS) {
      const result = db.query('SELECT 1').then(
        () => true,
        (error: unknown) => {
          console.error('Health check failed:', error instanceof Error ? error.message : error);
          return false;
        },
      );
      last = { at: Date.now(), result };
    }
    return last.result;
  };
}

export function createApp(context: Context): Express {
  const { db, config } = context;
  const app = express();
  app.set('trust proxy', config.trustProxyHops);
  app.use(
    helmet({
      // The default, no-referrer, makes browsers hide the Origin of our own forms.
      referrerPolicy: { policy: 'same-origin' },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'"],
          connectSrc: ["'self'"],
          baseUri: ["'none'"],
          frameAncestors: ["'none'"],
          // No form-action: Chrome applies it to redirects too, and signing in
          // ends with a redirect to the app. All HTML is escaped (see html.ts).
        },
      },
    }),
  );

  const isHealthy = createHealthCheck(db);
  app.get('/healthz', async (_req, res) => {
    const healthy = await isHealthy();
    res
      .set('Cache-Control', 'no-store')
      .status(healthy ? 200 : 503)
      .json({ status: healthy ? 'ok' : 'unavailable' });
  });

  app.use('/static/vendor', express.static(VENDOR_DIR, { index: false, maxAge: '1h' }));
  app.use(
    '/static',
    express.static(PUBLIC_DIR, {
      index: false,
      maxAge: '1h',
      // Files that scripts import have no version in their address, so browsers must check those.
      setHeaders: (res) => {
        if (!res.req.url?.includes('?v=')) res.setHeader('Cache-Control', 'no-cache');
      },
    }),
  );
  app.get('/', async (req, res) => {
    const signedIn = Boolean(await currentSession(context, req));
    res.send(homePage({ signedIn, demoAppUrls: config.demoAppUrls }));
  });
  app.get('/privacy', (_req, res) => {
    res.send(privacyPage(config.contactEmail));
  });
  app.use(oidcRoutes(context));
  app.use(loginRoutes(context));
  app.use(passkeyRoutes(context));
  app.use(accountRoutes(context));
  app.use(demoRoutes(context));

  app.use((req, res) => {
    res.status(404);
    if (req.accepts(['json', 'html']) === 'html') {
      res.send(messagePage('Page not found', 'Check the address and try again.'));
    } else {
      res.json({ error: 'not_found' });
    }
  });
  app.use(handleError);
  return app;
}
