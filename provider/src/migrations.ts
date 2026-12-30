import { fileURLToPath } from 'node:url';
import { runner } from 'node-pg-migrate';

// Resolves to the same folder from src/ (tsx) and dist/ (Docker image).
const MIGRATIONS_DIR = fileURLToPath(new URL('../migrations', import.meta.url));

export async function runMigrations(
  databaseUrl: string,
  direction: 'up' | 'down' = 'up',
): Promise<string[]> {
  const applied = await runner({
    databaseUrl,
    dir: MIGRATIONS_DIR,
    direction,
    migrationsTable: 'schema_migrations',
    // "up" applies everything pending; "down" undoes only the latest migration.
    count: direction === 'up' ? Infinity : 1,
    log: () => undefined,
  });
  return applied.map((migration) => migration.name);
}
