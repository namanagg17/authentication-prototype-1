import { execFile } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { promisify } from 'node:util';
import type { Page } from 'playwright-core';
import { z } from 'zod';
import { randomToken, sha256 } from '../src/crypto.js';
import { RATE_LIMITS } from '../src/rate-limit.js';
import { CLIENT_IDS, sleep, TEST_USER, type Target } from './target.js';

const SUITE = 'https://www.certification.openid.net/';
const ALIAS = 'rekeyed';
const CALLBACK = `${SUITE}test/a/${ALIAS}/callback`;
// Each sign-in makes two passkey requests. Leaves room for a few more.
const SIGN_INS_PER_WINDOW = RATE_LIMITS.passkeyPerIp.max / 2 - 4;
const WINDOW_MS = RATE_LIMITS.passkeyPerIp.windowSeconds * 1000;

const environment = z.object({
  CONFORMANCE_TOKEN: z.string().min(1),
  ISSUER: z.url(),
  EC2_INSTANCE: z.string().min(1),
});
const run = promisify(execFile);

async function aws(...args: readonly string[]): Promise<string> {
  return (await run('aws', [...args, '--output', 'text'])).stdout.trim();
}

/** Runs SQL on the production database, through Systems Manager. */
async function sql(instance: string, statements: string): Promise<void> {
  const encoded = Buffer.from(statements).toString('base64');
  const command = `cd /opt/oidc/current && echo ${encoded} | base64 -d | docker compose exec -T db psql --quiet --single-transaction -v ON_ERROR_STOP=1 -U postgres -d oidc`;
  const id = await aws(
    'ssm', 'send-command', '--document-name', 'AWS-RunShellScript', '--instance-ids', instance,
    '--parameters', JSON.stringify({ commands: [command] }), '--query', 'Command.CommandId',
  );
  const result = ['ssm', 'get-command-invocation', '--command-id', id, '--instance-id', instance];
  for (let i = 0; i < 30; i += 1) {
    await sleep(1_000);
    const status = await aws(...result, '--query', 'Status').catch(() => 'Pending');
    if (status === 'Success') return;
    if (!['Pending', 'InProgress', 'Delayed'].includes(status)) {
      throw new Error(`SQL ${status}: ${await aws(...result, '--query', 'StandardErrorContent')}`);
    }
  }
  throw new Error('SQL took too long');
}

const REMOVE = `
  DELETE FROM users WHERE email = '${TEST_USER}';
  DELETE FROM clients WHERE id IN (${CLIENT_IDS.map((id) => `'${id}'`).join(', ')});`;

/** A passkey made here instead of on a device. The database only gets its public half. */
function createPasskey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x = '', y = '' } = publicKey.export({ format: 'jwk' });
  // COSE: {kty: EC2, alg: ES256, crv: P-256, x, y}
  const cose = Buffer.concat([
    Buffer.from('a5010203262001215820', 'hex'), Buffer.from(x, 'base64url'),
    Buffer.from('225820', 'hex'), Buffer.from(y, 'base64url'),
  ]);
  return {
    id: randomBytes(32),
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    cose: cose.toString('hex'),
  };
}

/**
 * The suite is the OpenID Foundation's, and the provider is the live site. Creates a test
 * account and test clients there, and removes them afterwards. Signs in with a passkey,
 * so no emails are sent and the rate limits stay on.
 */
export async function officialTarget(): Promise<Target> {
  const env = environment.parse(process.env);
  const passkey = createPasskey();
  const secrets = { 'conformance-1': randomToken(), 'conformance-2': randomToken(), 'conformance-post': randomToken() };
  const clients = CLIENT_IDS.map(
    (id) => `('${id}', '${id}', '${sha256(secrets[id])}', ARRAY['${CALLBACK}'], false)`,
  );
  await sql(env.EC2_INSTANCE, `${REMOVE}
    INSERT INTO clients (id, name, secret_hash, redirect_uris, require_pkce) VALUES ${clients.join(', ')};
    WITH person AS (INSERT INTO users (email, display_name) VALUES ('${TEST_USER}', 'Conformance test') RETURNING id)
    INSERT INTO passkeys (credential_id, user_id, public_key, counter)
    SELECT '${passkey.id.toString('base64url')}', id, decode('${passkey.cose}', 'hex'), 0 FROM person;`);

  const signIns: number[] = [];
  return {
    suite: SUITE,
    api: `${SUITE}api/`,
    suiteHeaders: { Authorization: `Bearer ${env.CONFORMANCE_TOKEN}` },
    provider: env.ISSUER,
    alias: ALIAS,
    callback: CALLBACK,
    description: 'Rekeyed, the live site',
    secrets,
    async beforeTest() {
      const earlier = signIns.at(-SIGN_INS_PER_WINDOW);
      const wait = earlier === undefined ? 0 : earlier + WINDOW_MS - Date.now();
      if (wait > 0) {
        console.log(`Waiting ${Math.ceil(wait / 1000)} s, to stay within the sign-in limit`);
        await sleep(wait);
      }
    },
    async signIn(page: Page) {
      const device = await page.context().newCDPSession(page);
      await device.send('WebAuthn.enable');
      const { authenticatorId } = await device.send('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
          isUserVerified: true, automaticPresenceSimulation: true,
        },
      });
      await device.send('WebAuthn.addCredential', {
        authenticatorId,
        credential: {
          credentialId: passkey.id.toString('base64'), isResidentCredential: true,
          rpId: new URL(env.ISSUER).hostname, privateKey: passkey.privateKey,
          userHandle: Buffer.from('conformance').toString('base64'),
          // The provider rejects a counter that doesn't grow.
          signCount: signIns.length,
        },
      });
      signIns.push(Date.now());
      await page.getByRole('button', { name: 'Use a passkey' }).click();
    },
    close: () => sql(env.EC2_INSTANCE, REMOVE),
  };
}
