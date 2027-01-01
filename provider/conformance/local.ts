import { saveClient } from '../src/clients.js';
import { createPool } from '../src/db.js';
import { startMailServer } from '../tests/support/mail-server.js';
import { sleep, TEST_USER, type ClientId, type Target } from './target.js';

const ALIAS = 'oidc-provider';
const SUITE = 'https://localhost.emobix.co.uk:8443/';
const CALLBACK = `${SUITE}test/a/${ALIAS}/callback`;
const MAIL_PORT = 9444;
const POLL_MS = 250;

/** The suite and the provider both run in Docker here. Codes go to a mail server in this process. */
export async function localTarget(): Promise<Target> {
  const mail = await startMailServer(
    {},
    { port: MAIL_PORT, host: process.platform === 'linux' ? '0.0.0.0' : '127.0.0.1' },
  );
  const db = createPool(
    `postgres://oidc:${process.env.POSTGRES_PASSWORD ?? 'localdev'}@127.0.0.1:5433/oidc`,
  );
  const register = (id: ClientId) =>
    saveClient(db, { id, name: id, redirectUris: [CALLBACK], requirePkce: false });

  async function nextCode(): Promise<string> {
    for (let i = 0; i < 40; i += 1) {
      const message = mail.messages.shift();
      if (message) return /^Subject: (\d{6})/m.exec(message)?.[1] ?? '';
      await sleep(POLL_MS);
    }
    throw new Error('No sign-in code arrived');
  }

  return {
    suite: SUITE,
    api: 'https://localhost:8443/api/',
    provider: 'https://op.test:9443',
    alias: ALIAS,
    callback: CALLBACK,
    description: 'Local run',
    browserArgs: ['--host-resolver-rules=MAP op.test 127.0.0.1, MAP localhost.emobix.co.uk 127.0.0.1'],
    secrets: {
      'conformance-1': await register('conformance-1'),
      'conformance-2': await register('conformance-2'),
      'conformance-post': await register('conformance-post'),
    },
    async beforeTest() {
      await db.query('DELETE FROM rate_limits');
    },
    async signIn(page) {
      await page.getByLabel('Email address').fill(TEST_USER);
      await page.getByRole('button', { name: 'Email me a code' }).click();
      await page.getByLabel('Code').fill(await nextCode());
      await page.getByRole('button', { name: 'Sign in' }).click();
    },
    async close() {
      await Promise.all([db.end(), mail.close()]);
    },
  };
}
