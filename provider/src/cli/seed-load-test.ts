import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { saveClient } from '../clients.js';
import { loadConfig } from '../config.js';
import { createPool, withTransaction } from '../db.js';
import { createGrant } from '../tokens.js';

// Prints a client secret and one refresh token per virtual user, for load/refresh.js.
// The accounts are temporary: the regular cleanup deletes them after two hours.
const CLIENT_ID = 'load-test';
const count = z.coerce.number().int().min(1).max(1_000).parse(process.argv[2] ?? 50);

const db = createPool(loadConfig(process.env).databaseUrl);
try {
  const secret = await saveClient(db, { id: CLIENT_ID, name: 'Load test', redirectUris: [] });
  const tokens: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const token = await withTransaction(db, async (tx) => {
      const { rows } = await tx.query<{ id: string }>(
        `INSERT INTO users (email, display_name, demo_expires_at)
         VALUES ($1, 'Load test', now() + interval '2 hours') RETURNING id`,
        [`${randomUUID()}@loadtest.invalid`],
      );
      const { refreshToken } = await createGrant(tx, {
        clientId: CLIENT_ID,
        userId: rows[0]?.id ?? '',
        sessionId: null,
        scope: 'openid',
        authTime: new Date(),
      });
      return refreshToken;
    });
    tokens.push(token);
  }
  console.log(JSON.stringify({ clientId: CLIENT_ID, secret, tokens }));
} finally {
  await db.end();
}
