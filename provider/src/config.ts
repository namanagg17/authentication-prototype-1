import { z } from 'zod';

const DEFAULT_PORT = 3000;
const MAX_PORT = 65_535;

const issuerSchema = z.url({ protocol: /^https?$/ }).refine((value) => {
  const url = new URL(value);
  const isLocal = url.hostname === 'localhost';
  return url.origin === value && (url.protocol === 'https:' || isLocal);
});

const envSchema = z.object({
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  PORT: z.coerce.number().int().min(1).max(MAX_PORT).default(DEFAULT_PORT),
  // The public address, without a trailing slash. Plain http only works on localhost.
  ISSUER: issuerSchema.default(`http://localhost:${DEFAULT_PORT}`),
  // How many proxies in front of us to trust for the visitor's IP address.
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
  // Shown on the privacy page for questions and security reports.
  CONTACT_EMAIL: z.email().optional(),
  // The demo apps to link from the home page, separated by commas.
  DEMO_APP_URLS: z
    .string()
    .transform((value) => value.split(','))
    .pipe(z.array(z.url({ protocol: /^https?$/ })))
    .optional(),
});

export interface Config {
  readonly databaseUrl: string;
  readonly port: number;
  readonly issuer: string;
  readonly trustProxyHops: number;
  readonly contactEmail?: string | undefined;
  readonly demoAppUrls?: readonly string[] | undefined;
}

export function parseEnv<T extends z.ZodType>(schema: T, env: NodeJS.ProcessEnv): z.output<T> {
  const result = schema.safeParse(env);
  if (!result.success) {
    // Name the variables only: DATABASE_URL contains a password.
    const names = [...new Set(result.error.issues.map((issue) => issue.path.join('.')))];
    throw new Error(`Missing or invalid environment variables: ${names.join(', ')}`);
  }
  return result.data;
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const parsed = parseEnv(envSchema, env);
  return {
    databaseUrl: parsed.DATABASE_URL,
    port: parsed.PORT,
    issuer: parsed.ISSUER,
    trustProxyHops: parsed.TRUST_PROXY_HOPS,
    contactEmail: parsed.CONTACT_EMAIL,
    demoAppUrls: parsed.DEMO_APP_URLS,
  };
}
