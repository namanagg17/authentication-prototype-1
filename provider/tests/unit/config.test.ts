import { describe, expect, test } from 'vitest';
import { loadConfig } from '../../src/config.js';

const DATABASE_URL = 'postgres://user:hunter2@localhost:5432/app';

describe('loadConfig', () => {
  test('uses port 3000 when PORT is not set', () => {
    expect(loadConfig({ DATABASE_URL })).toMatchObject({ databaseUrl: DATABASE_URL, port: 3000 });
  });

  test('reads PORT as a number', () => {
    expect(loadConfig({ DATABASE_URL, PORT: '8080' }).port).toBe(8080);
  });

  test('names DATABASE_URL when it is missing', () => {
    expect(() => loadConfig({})).toThrow(/DATABASE_URL/);
  });

  test.each(['0', '65536', 'abc'])('rejects PORT=%s', (PORT) => {
    expect(() => loadConfig({ DATABASE_URL, PORT })).toThrow(/PORT/);
  });

  test('reads the demo app addresses as a list', () => {
    const DEMO_APP_URLS = 'https://a.example,https://b.example';

    expect(loadConfig({ DATABASE_URL, DEMO_APP_URLS }).demoAppUrls).toEqual(['https://a.example', 'https://b.example']);
  });

  test('rejects a demo app address that could run a script', () => {
    expect(() => loadConfig({ DATABASE_URL, DEMO_APP_URLS: 'javascript:alert(1)' })).toThrow(/DEMO_APP_URLS/);
  });

  test('does not leak the password when DATABASE_URL is invalid', () => {
    expect(() => loadConfig({ DATABASE_URL: 'mysql://user:hunter2@localhost/app' })).toThrow(
      /^(?!.*hunter2).*DATABASE_URL.*$/,
    );
  });
});
