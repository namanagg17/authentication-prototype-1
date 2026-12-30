import { loadConfig } from './config.js';
import { runMigrations } from './migrations.js';

const applied = await runMigrations(loadConfig(process.env).databaseUrl);
console.log(applied.length > 0 ? `Applied: ${applied.join(', ')}` : 'Database is up to date');
