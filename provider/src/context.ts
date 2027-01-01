import type { Config } from './config.js';
import type { Database } from './db.js';
import type { SendEmail } from './email.js';
import type { KeyStore } from './keys.js';

/** Everything a route needs, passed in explicitly so tests can replace any part. */
export interface Context {
  readonly db: Database;
  readonly keys: KeyStore;
  readonly sendEmail: SendEmail;
  readonly issuer: string;
  readonly config: Pick<Config, 'trustProxyHops' | 'contactEmail' | 'demoAppUrls'>;
}
