import pg from 'pg';

const CONNECT_TIMEOUT_MS = 3_000;
const QUERY_TIMEOUT_MS = 5_000;

export type Database = pg.Pool;
export type Queryable = pg.Pool | pg.PoolClient;

export function createPool(databaseUrl: string): Database {
  const pool = new pg.Pool({
    connectionString: databaseUrl,
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
    query_timeout: QUERY_TIMEOUT_MS,
  });
  // Without a listener, a dropped idle connection would crash the process.
  pool.on('error', (error) => {
    console.error('Idle database connection failed:', error.message);
  });
  return pool;
}

/**
 * Commits when `work` returns and rolls back when it throws. To save a revocation
 * and still report an error, return the error instead of throwing it.
 */
export async function withTransaction<T>(
  db: Database,
  work: (tx: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await db.connect();
  let broken: Error | undefined;
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch((rollbackError: unknown) => {
      // Don't return a connection with an open transaction to the pool.
      broken = rollbackError instanceof Error ? rollbackError : new Error('Rollback failed');
    });
    throw error;
  } finally {
    client.release(broken);
  }
}
