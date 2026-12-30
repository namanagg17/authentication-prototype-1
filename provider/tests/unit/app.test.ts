import express from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { createApp, handleError } from '../../src/app.js';

const healthyDb = { query: () => Promise.resolve() };
const brokenDb = { query: () => Promise.reject(new Error('connect refused at 10.0.0.5')) };

describe('app', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('GET /healthz returns 200 when the database answers', async () => {
    const response = await request(createApp(healthyDb)).get('/healthz');

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: 'ok' });
    expect(response.headers['cache-control']).toBe('no-store');
  });

  test('GET /healthz returns 503 without internal details when the database is down', async () => {
    const response = await request(createApp(brokenDb)).get('/healthz');

    expect(response.status).toBe(503);
    expect(response.body).toEqual({ status: 'unavailable' });
  });

  test('unknown paths return a JSON 404 and do not advertise Express', async () => {
    const response = await request(createApp(healthyDb)).get('/nope');

    expect(response.status).toBe(404);
    expect(response.body).toEqual({ error: 'not_found' });
    expect(response.headers).not.toHaveProperty('x-powered-by');
  });

  test('responses carry security headers', async () => {
    const response = await request(createApp(healthyDb)).get('/healthz');

    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(response.headers['content-security-policy']).toContain("default-src 'self'");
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

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('hides the details of unexpected errors but logs them', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined);

    const response = await request(appWithFailingRoutes()).get('/crash');

    expect(response.status).toBe(500);
    expect(response.text).toBe('{"error":"server_error"}');
    expect(log).toHaveBeenCalledOnce();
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
