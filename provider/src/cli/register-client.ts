import { parseArgs } from 'node:util';
import { z } from 'zod';
import { saveClient } from '../clients.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';

const { values } = parseArgs({
  options: {
    id: { type: 'string' },
    name: { type: 'string' },
    redirect: { type: 'string', multiple: true },
    'post-logout': { type: 'string', multiple: true, default: [] },
    'no-pkce': { type: 'boolean', default: false },
  },
});
const parsed = z
  .object({ id: z.string().min(1), name: z.string().min(1), redirect: z.array(z.url()).min(1), 'post-logout': z.array(z.url()) })
  .safeParse(values);
if (!parsed.success) {
  console.error('Usage: --id ID --name NAME --redirect URL [--post-logout URL] [--no-pkce]');
  process.exit(1);
}

const db = createPool(loadConfig(process.env).databaseUrl);
try {
  const secret = await saveClient(db, {
    id: parsed.data.id,
    name: parsed.data.name,
    redirectUris: parsed.data.redirect,
    postLogoutRedirectUris: parsed.data['post-logout'],
    requirePkce: !values['no-pkce'],
    // Lets a deployment choose the secret, so it can be given to the app too.
    ...(process.env.CLIENT_SECRET ? { secret: process.env.CLIENT_SECRET } : {}),
  });
  console.log(process.env.CLIENT_SECRET ? 'Saved' : `Secret (shown once): ${secret}`);
} finally {
  await db.end();
}
