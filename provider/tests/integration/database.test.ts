import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { createApp } from '../../src/app.js';
import { loadConfig } from '../../src/config.js';
import { createPool } from '../../src/db.js';
import { runMigrations } from '../../src/migrations.js';

// Every run gets its own throwaway database, so development data is never touched.
const testDatabase = `test_${randomUUID().replaceAll('-', '')}`;
const { databaseUrl: adminUrl } = loadConfig(process.env);
const testUrl = Object.assign(new URL(adminUrl), { pathname: `/${testDatabase}` }).href;

describe('against a real PostgreSQL', () => {
  let admin: pg.Pool;
  let pool: pg.Pool;

  beforeAll(async () => {
    admin = createPool(adminUrl);
    await admin.query(`CREATE DATABASE ${testDatabase}`);
    pool = createPool(testUrl);
    await runMigrations(testUrl);
  });

  afterAll(async () => {
    await pool.end();
    await admin.query(`DROP DATABASE IF EXISTS ${testDatabase} WITH (FORCE)`);
    await admin.end();
  });

  test('GET /healthz returns 200', async () => {
    const response = await request(createApp(pool)).get('/healthz');

    expect(response.status).toBe(200);
  });

  test('running migrations again changes nothing', async () => {
    expect(await runMigrations(testUrl)).toEqual([]);
  });

  test('emails are unique regardless of capitalisation', async () => {
    const insert = 'INSERT INTO users (email, display_name) VALUES ($1, $2)';
    await pool.query(insert, ['ada@example.com', 'Ada']);

    await expect(pool.query(insert, ['ADA@example.com', 'Ada'])).rejects.toMatchObject({
      constraint: 'users_email_unique',
    });
  });

  test('the latest migration can be undone and reapplied', async () => {
    const undone = await runMigrations(testUrl, 'down');

    expect(undone).toHaveLength(1);
    expect(await runMigrations(testUrl)).toEqual(undone);
  });
});
