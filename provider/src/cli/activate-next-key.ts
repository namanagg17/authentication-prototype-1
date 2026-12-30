import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { activateNextKey } from '../keys.js';

const db = createPool(loadConfig(process.env).databaseUrl);
try {
  console.log(`Now signing with ${await activateNextKey(db)}`);
} finally {
  await db.end();
}
