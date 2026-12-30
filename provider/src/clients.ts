import { randomToken, safeEqual, sha256 } from './crypto.js';
import type { Queryable } from './db.js';
import { invalidClient, invalidRequest } from './oauth-error.js';

export interface Client {
  readonly id: string;
  readonly name: string;
  readonly secretHash: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  readonly requirePkce: boolean;
}

export interface NewClient {
  readonly id: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris?: readonly string[];
  readonly requirePkce?: boolean;
  readonly secret?: string;
}

export async function findClient(db: Queryable, id: string): Promise<Client | undefined> {
  const { rows } = await db.query<Client>(
    `SELECT id, name, secret_hash AS "secretHash", redirect_uris AS "redirectUris",
            post_logout_redirect_uris AS "postLogoutRedirectUris", require_pkce AS "requirePkce"
     FROM clients WHERE id = $1`,
    [id],
  );
  return rows[0];
}

/** Creates or updates a client and returns its secret, which is not stored anywhere. */
export async function saveClient(db: Queryable, client: NewClient): Promise<string> {
  const secret = client.secret ?? randomToken();
  await db.query(
    `INSERT INTO clients (id, name, secret_hash, redirect_uris, post_logout_redirect_uris, require_pkce)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (id) DO UPDATE SET name = excluded.name, secret_hash = excluded.secret_hash,
       redirect_uris = excluded.redirect_uris, require_pkce = excluded.require_pkce,
       post_logout_redirect_uris = excluded.post_logout_redirect_uris`,
    [
      client.id,
      client.name,
      sha256(secret),
      client.redirectUris,
      client.postLogoutRedirectUris ?? [],
      client.requirePkce ?? true,
    ],
  );
  return secret;
}

interface Credentials {
  readonly id: string;
  readonly secret: string;
}

function parseBasic(header: string): Credentials {
  const encoded = /^Basic +([A-Za-z0-9+/=]+)$/i.exec(header)?.[1];
  const decoded = Buffer.from(encoded ?? '', 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  if (separator < 1) throw invalidClient();
  try {
    // RFC 6749 section 2.3.1: both halves are form-encoded before base64.
    const decode = (part: string) => decodeURIComponent(part.replaceAll('+', ' '));
    return { id: decode(decoded.slice(0, separator)), secret: decode(decoded.slice(separator + 1)) };
  } catch {
    throw invalidClient();
  }
}

/** Accepts client_secret_basic or client_secret_post, but not both at once. */
export async function authenticateClient(
  db: Queryable,
  authorization: string | undefined,
  body: { client_id?: string | undefined; client_secret?: string | undefined },
): Promise<Client> {
  let credentials: Credentials;
  if (authorization) {
    if (body.client_secret) throw invalidRequest('Use only one client authentication method');
    credentials = parseBasic(authorization);
    if (body.client_id && body.client_id !== credentials.id) throw invalidClient();
  } else {
    if (!body.client_id || !body.client_secret) throw invalidClient();
    credentials = { id: body.client_id, secret: body.client_secret };
  }
  const client = await findClient(db, credentials.id);
  // Compare even when the client doesn't exist, so timing doesn't reveal which IDs do.
  const matches = safeEqual(sha256(credentials.secret), client?.secretHash ?? sha256(''));
  if (!client || !matches) throw invalidClient();
  return client;
}
