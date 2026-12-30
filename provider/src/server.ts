import { createApp } from './app.js';
import { startCleanup } from './cleanup.js';
import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { createEmailSender } from './email.js';
import { createKeyStore } from './keys.js';
import { loadPrivateJwks } from './key-source.js';

const SHUTDOWN_TIMEOUT_MS = 10_000;

const config = loadConfig(process.env);
const db = createPool(config.databaseUrl);
const app = createApp({
  db,
  config,
  issuer: config.issuer,
  keys: await createKeyStore(db, config.issuer, await loadPrivateJwks(process.env)),
  sendEmail: createEmailSender(process.env, config.issuer),
});
const cleanupTimer = startCleanup(db);

const server = app.listen(config.port, (error) => {
  if (error) throw error;
  console.log(`Listening on port ${config.port}`);
});

function shutdown(signal: string): void {
  console.log(`${signal} received, shutting down`);
  clearInterval(cleanupTimer);
  setTimeout(() => {
    console.error('Shutdown timed out');
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS).unref();

  server.close(() => {
    db.end().catch((error: unknown) => {
      console.error('Closing the database pool failed:', error);
      process.exitCode = 1;
    });
  });
}

process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
