import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createPool } from './db.js';

const SHUTDOWN_TIMEOUT_MS = 10_000;

const config = loadConfig(process.env);
const pool = createPool(config.databaseUrl);

const server = createApp(pool).listen(config.port, (error) => {
  if (error) throw error;
  console.log(`Listening on port ${config.port}`);
});

function shutdown(signal: string): void {
  console.log(`${signal} received, shutting down`);
  setTimeout(() => {
    console.error('Shutdown timed out');
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS).unref();

  server.close(() => {
    pool.end().catch((error: unknown) => {
      console.error('Closing the database pool failed:', error);
      process.exitCode = 1;
    });
  });
}

process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
