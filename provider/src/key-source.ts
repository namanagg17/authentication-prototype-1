import { readFile } from 'node:fs/promises';
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import { z } from 'zod';
import { parseEnv } from './config.js';

const keySourceSchema = z.union([
  z.object({ SIGNING_KEYS_PARAMETER: z.string().startsWith('/') }),
  z.object({ SIGNING_KEYS_FILE: z.string().min(1) }),
]);

/** Production reads an encrypted AWS parameter. A file is for local development. */
export async function loadPrivateJwks(env: NodeJS.ProcessEnv): Promise<unknown> {
  if (!env.SIGNING_KEYS_PARAMETER && !env.SIGNING_KEYS_FILE) {
    throw new Error('Set SIGNING_KEYS_PARAMETER or SIGNING_KEYS_FILE');
  }
  const source = parseEnv(keySourceSchema, env);
  if ('SIGNING_KEYS_FILE' in source) {
    return JSON.parse(await readFile(source.SIGNING_KEYS_FILE, 'utf8'));
  }
  const response = await new SSMClient().send(
    new GetParameterCommand({ Name: source.SIGNING_KEYS_PARAMETER, WithDecryption: true }),
  );
  return JSON.parse(response.Parameter?.Value ?? 'null');
}
