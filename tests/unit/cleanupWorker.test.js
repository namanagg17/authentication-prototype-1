/**
 * unit/cleanupWorker.test.js
 *
 * Unit tests for idp/cleanup.js (startCleanupWorker).
 *
 * What we are testing:
 *   - Cleanup runs DELETE queries for both sessions and auth_codes
 *   - DB error in sessions query does NOT prevent auth_codes query from running
 *     (individual try/catch blocks — resilience guarantee)
 *   - DB error in auth_codes query does NOT crash the process
 *   - setInterval is called with the correct 15-minute interval
 *   - intervalId.unref() is called (process exit not blocked)
 *   - Worker does NOT run immediately on start (first run is deferred)
 *
 * We use a fake pool that records which queries were called and
 * can be configured to throw on demand.
 */

import { jest } from '@jest/globals';
import { startCleanupWorker } from '../../idp/cleanup.js';

// ── Fake pool factory ──────────────────────────────────────────────────────────
function makeFakePool({
  sessionQueryError = null,
  codeQueryError = null,
  sessionRowCount = 0,
  codeRowCount = 0,
} = {}) {
  const calls = [];

  const pool = {
    calls,
    async query(sql) {
      calls.push(sql.trim());

      if (sql.includes('sessions') && sessionQueryError) {
        throw sessionQueryError;
      }
      if (sql.includes('auth_codes') && codeQueryError) {
        throw codeQueryError;
      }
      if (sql.includes('sessions')) {
        return { rowCount: sessionRowCount };
      }
      if (sql.includes('auth_codes')) {
        return { rowCount: codeRowCount };
      }
      return { rowCount: 0 };
    },
  };

  return pool;
}

// ── Capture real setInterval / clearInterval ───────────────────────────────────
let originalSetInterval;
let originalClearInterval;
let capturedIntervals = [];

beforeEach(() => {
  originalSetInterval = globalThis.setInterval;
  originalClearInterval = globalThis.clearInterval;
  capturedIntervals = [];

  globalThis.setInterval = jest.fn((fn, delay) => {
    const id = originalSetInterval(fn, delay);
    // Give it an unref method so we can verify it's called
    id.unref = jest.fn();
    capturedIntervals.push({ id, fn, delay });
    return id;
  });
});

afterEach(() => {
  // Clear all captured intervals
  capturedIntervals.forEach(({ id }) => originalClearInterval(id));
  capturedIntervals = [];
  globalThis.setInterval = originalSetInterval;
  globalThis.clearInterval = originalClearInterval;
  jest.clearAllMocks();
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 1: Interval configuration
// ──────────────────────────────────────────────────────────────────────────────
describe('startCleanupWorker – interval setup', () => {
  test('registers a setInterval with 15-minute delay', () => {
    const pool = makeFakePool();
    startCleanupWorker(pool);

    expect(globalThis.setInterval).toHaveBeenCalledTimes(1);
    const [, delay] = globalThis.setInterval.mock.calls[0];
    expect(delay).toBe(15 * 60 * 1000);
  });

  test('calls unref() on the interval so process can exit cleanly', () => {
    const pool = makeFakePool();
    startCleanupWorker(pool);

    const { id } = capturedIntervals[0];
    expect(id.unref).toHaveBeenCalledTimes(1);
  });

  test('does NOT run cleanup immediately on start (first run is deferred)', () => {
    const pool = makeFakePool();
    startCleanupWorker(pool);

    // At the moment startCleanupWorker returns, no queries should have been fired
    expect(pool.calls).toHaveLength(0);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 2: Cleanup run — happy path
// ──────────────────────────────────────────────────────────────────────────────
describe('startCleanupWorker – cleanup run (happy path)', () => {
  test('runs DELETE on sessions when interval fires', async () => {
    const pool = makeFakePool({ sessionRowCount: 3, codeRowCount: 1 });
    startCleanupWorker(pool);

    // Manually invoke the registered cleanup function
    const { fn } = capturedIntervals[0];
    await fn();

    const sessionQuery = pool.calls.find(q => q.includes('sessions'));
    expect(sessionQuery).toBeDefined();
    expect(sessionQuery).toContain('expires_at < NOW()');
  });

  test('runs DELETE on auth_codes when interval fires', async () => {
    const pool = makeFakePool({ sessionRowCount: 0, codeRowCount: 2 });
    startCleanupWorker(pool);

    const { fn } = capturedIntervals[0];
    await fn();

    const codeQuery = pool.calls.find(q => q.includes('auth_codes'));
    expect(codeQuery).toBeDefined();
    expect(codeQuery).toContain('expires_at < NOW()');
  });

  test('executes both DELETE queries in a single cleanup run', async () => {
    const pool = makeFakePool();
    startCleanupWorker(pool);

    const { fn } = capturedIntervals[0];
    await fn();

    expect(pool.calls.length).toBe(2);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 3: Error resilience — DB failure in sessions query
// ──────────────────────────────────────────────────────────────────────────────
describe('startCleanupWorker – resilience (session query fails)', () => {
  test('still runs auth_codes DELETE even when sessions DELETE throws', async () => {
    const dbError = new Error('connection terminated unexpectedly');
    const pool = makeFakePool({ sessionQueryError: dbError });
    startCleanupWorker(pool);

    const { fn } = capturedIntervals[0];

    // Should NOT throw — errors are caught per-query
    await expect(fn()).resolves.toBeUndefined();

    const codeQuery = pool.calls.find(q => q.includes('auth_codes'));
    expect(codeQuery).toBeDefined();
  });

  test('does not crash the process on session query error', async () => {
    const pool = makeFakePool({ sessionQueryError: new Error('DB down') });
    startCleanupWorker(pool);

    const { fn } = capturedIntervals[0];
    // The promise must resolve (not reject) — process survival guarantee
    await expect(fn()).resolves.not.toThrow();
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 4: Error resilience — DB failure in auth_codes query
// ──────────────────────────────────────────────────────────────────────────────
describe('startCleanupWorker – resilience (auth_codes query fails)', () => {
  test('completes sessions DELETE even when auth_codes DELETE throws', async () => {
    const pool = makeFakePool({
      sessionRowCount: 5,
      codeQueryError: new Error('deadlock detected'),
    });
    startCleanupWorker(pool);

    const { fn } = capturedIntervals[0];
    await expect(fn()).resolves.toBeUndefined();

    const sessionQuery = pool.calls.find(q => q.includes('sessions'));
    expect(sessionQuery).toBeDefined();
  });

  test('does not crash the process on auth_codes query error', async () => {
    const pool = makeFakePool({ codeQueryError: new Error('timeout') });
    startCleanupWorker(pool);
    await expect(capturedIntervals[0].fn()).resolves.not.toThrow();
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// SUITE 5: Both queries fail simultaneously
// ──────────────────────────────────────────────────────────────────────────────
describe('startCleanupWorker – resilience (both queries fail)', () => {
  test('does not throw when both sessions and auth_codes queries fail', async () => {
    const pool = makeFakePool({
      sessionQueryError: new Error('network error'),
      codeQueryError: new Error('network error'),
    });
    startCleanupWorker(pool);

    await expect(capturedIntervals[0].fn()).resolves.toBeUndefined();
  });
});
