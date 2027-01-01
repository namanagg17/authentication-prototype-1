import express from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { createApp, handleError } from '../../src/app.js';
import { assetUrl } from '../../src/assets.js';
import type { Context } from '../../src/context.js';

function appWithDatabase(query: () => Promise<unknown>) {
  return createApp({
    db: { query },
    issuer: 'http://localhost:3000',
    config: { trustProxyHops: 0 },
  } as unknown as Context);
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('app', () => {
  test('GET /healthz returns 200 when the database answers', async () => {
    const response = await request(appWithDatabase(() => Promise.resolve())).get('/healthz');

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: 'ok' });
    expect(response.headers['cache-control']).toBe('no-store');
  });

  test('GET /healthz returns 503 without internal details when the database is down', async () => {
    const query = () => Promise.reject(new Error('connect refused at 10.0.0.5'));

    const response = await request(appWithDatabase(query)).get('/healthz');

    expect(response.status).toBe(503);
    expect(response.body).toEqual({ status: 'unavailable' });
  });

  test('many health checks in a row cause one database query', async () => {
    const query = vi.fn(() => Promise.resolve());
    const app = appWithDatabase(query);

    for (let i = 0; i < 5; i += 1) await request(app).get('/healthz');

    expect(query).toHaveBeenCalledOnce();
  });

  test('only versioned files are cached without checking', async () => {
    const app = appWithDatabase(() => Promise.resolve());

    const versioned = await request(app).get(assetUrl('style.css'));
    const imported = await request(app).get('/static/key-art.js');

    expect(versioned.headers['cache-control']).toContain('max-age=3600');
    expect(imported.headers['cache-control']).toBe('no-cache');
  });

  test('sends security headers and does not advertise Express', async () => {
    const response = await request(appWithDatabase(() => Promise.resolve())).get('/nope');

    expect(response.status).toBe(404);
    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(response.headers['content-security-policy']).toContain("default-src 'none'");
    expect(response.headers).not.toHaveProperty('x-powered-by');
  });
});

describe('handleError', () => {
  function appWithFailingRoutes() {
    const app = express();
    app.use(express.json());
    app.post('/echo', (_req, res) => {
      res.json({});
    });
    app.get('/crash', () => {
      throw new Error('password is hunter2');
    });
    app.use(handleError);
    return app;
  }

  test('hides the details of unexpected errors but logs them', async () => {
    const response = await request(appWithFailingRoutes()).get('/crash');

    expect(response.status).toBe(500);
    expect(response.text).toBe('{"error":"server_error"}');
    expect(console.error).toHaveBeenCalledOnce();
  });

  test('reports malformed requests as client errors', async () => {
    const response = await request(appWithFailingRoutes())
      .post('/echo')
      .set('Content-Type', 'application/json')
      .send('{broken');

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: 'invalid_request' });
  });
});
