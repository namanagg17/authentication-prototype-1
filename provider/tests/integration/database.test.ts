import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { runMigrations } from '../../src/migrations.js';
import { createTestDatabase, type TestDatabase } from '../support/harness.js';

describe('migrations', () => {
  let database: TestDatabase;
  beforeAll(async () => {
    database = await createTestDatabase();
  });
  afterAll(() => database.close());

  test('running them again changes nothing', async () => {
    expect(await runMigrations(database.url)).toEqual([]);
  });

  test('emails are unique regardless of capitalisation', async () => {
    const insert = 'INSERT INTO users (email, display_name) VALUES ($1, $2)';
    await database.db.query(insert, ['ada@example.com', 'Ada']);

    await expect(database.db.query(insert, ['ADA@example.com', 'Ada'])).rejects.toMatchObject({
      constraint: 'users_email_unique',
    });
  });

  test('the latest one can be undone and reapplied', async () => {
    const undone = await runMigrations(database.url, 'down');

    expect(undone).toHaveLength(1);
    expect(await runMigrations(database.url)).toEqual(undone);
  });
});
