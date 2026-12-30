import { z } from 'zod';

const DEFAULT_PORT = 3000;
const MAX_PORT = 65_535;

const envSchema = z.object({
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  PORT: z.coerce.number().int().min(1).max(MAX_PORT).default(DEFAULT_PORT),
});

export interface Config {
  readonly databaseUrl: string;
  readonly port: number;
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    // Name the variables only: DATABASE_URL contains a password.
    const names = [...new Set(result.error.issues.map((issue) => issue.path.join('.')))];
    throw new Error(`Missing or invalid environment variables: ${names.join(', ')}`);
  }
  return { databaseUrl: result.data.DATABASE_URL, port: result.data.PORT };
}
