import express, { type ErrorRequestHandler, type Express } from 'express';
import helmet from 'helmet';

export interface Database {
  query(sql: string): Promise<unknown>;
}

// Express and its parsers mark errors caused by the client with a 4xx status.
function clientErrorStatus(error: unknown): number | undefined {
  if (!(error instanceof Error) || !('status' in error)) return undefined;
  const { status } = error;
  return typeof status === 'number' && status >= 400 && status < 500 ? status : undefined;
}

// Express recognises error handlers by their four parameters.
export const handleError: ErrorRequestHandler = (error: unknown, _req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  const status = clientErrorStatus(error);
  if (status !== undefined) {
    res.status(status).json({ error: 'invalid_request' });
    return;
  }
  console.error('Unhandled request error:', error);
  res.status(500).json({ error: 'server_error' });
};

export function createApp(db: Database): Express {
  const app = express();
  app.use(helmet());

  app.get('/healthz', async (_req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      await db.query('SELECT 1');
      res.json({ status: 'ok' });
    } catch (error) {
      console.error('Health check failed:', error instanceof Error ? error.message : error);
      res.status(503).json({ status: 'unavailable' });
    }
  });

  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });
  app.use(handleError);

  return app;
}
