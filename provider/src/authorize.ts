import { z } from 'zod';
import { findClient, type Client } from './clients.js';
import { randomToken, sha256 } from './crypto.js';
import type { Queryable } from './db.js';
import type { KeyStore } from './keys.js';
import type { Session } from './sessions.js';

export const SUPPORTED_SCOPES = ['openid', 'profile', 'email'] as const;
const CODE_SECONDS = 60;
const REQUEST_MINUTES = 30;

const param = z.string().max(2_000).optional();
const paramsSchema = z.object({
  client_id: param,
  redirect_uri: param,
  response_type: param,
  response_mode: param,
  scope: param,
  state: param,
  nonce: param,
  prompt: param,
  max_age: z.string().regex(/^\d{1,9}$/).optional(),
  login_hint: param,
  id_token_hint: z.string().max(8_000).optional(),
  code_challenge: param,
  code_challenge_method: param,
  request: z.string().optional(),
  request_uri: z.string().optional(),
  registration: z.string().optional(),
});
type Params = z.output<typeof paramsSchema>;

export interface AuthorizationRequest {
  readonly params: Params;
  readonly client: Client;
  readonly redirectUri: string;
  readonly scope: string;
  readonly prompts: readonly string[];
  readonly hintedUserId?: string | undefined;
}

export type Validation =
  /** We don't know a safe place to send the browser, so show the error here. */
  | { readonly kind: 'page'; readonly message: string }
  | { readonly kind: 'redirect'; readonly url: string }
  | { readonly kind: 'ok'; readonly request: AuthorizationRequest };

export function redirectBack(
  issuer: string,
  redirectUri: string,
  state: string | undefined,
  result: Record<string, string>,
): string {
  const url = new URL(redirectUri);
  const params = { ...result, ...(state === undefined ? {} : { state }), iss: issuer };
  for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);
  return url.href;
}

function findProblem(params: Params, client: Client): [error: string, description: string] | null {
  const { response_type: type, code_challenge: challenge } = params;
  const prompts = params.prompt?.split(' ') ?? [];
  const checks: [boolean, string, string][] = [
    [params.request !== undefined, 'request_not_supported', 'request is not supported'],
    [params.request_uri !== undefined, 'request_uri_not_supported', 'request_uri is not supported'],
    [params.registration !== undefined, 'registration_not_supported', 'registration is not supported'],
    [!type, 'invalid_request', 'response_type is missing'],
    [type !== 'code', 'unsupported_response_type', 'Only response_type=code is supported'],
    [(params.response_mode ?? 'query') !== 'query', 'invalid_request', 'Only response_mode=query is supported'],
    [!params.scope?.split(' ').includes('openid'), 'invalid_scope', 'scope must include openid'],
    [prompts.includes('none') && prompts.length > 1, 'invalid_request', 'prompt=none must be used alone'],
    [!challenge && client.requirePkce, 'invalid_request', 'code_challenge is required'],
    [!challenge && params.code_challenge_method !== undefined, 'invalid_request', 'code_challenge is missing'],
    // Leaving the method out means "plain", which protects nothing.
    [Boolean(challenge) && params.code_challenge_method !== 'S256', 'invalid_request', 'code_challenge_method must be S256'],
    [Boolean(challenge) && !/^[A-Za-z0-9_-]{43}$/.test(challenge ?? ''), 'invalid_request', 'code_challenge is not a SHA-256 value'],
  ];
  const failed = checks.find(([isProblem]) => isProblem);
  return failed ? [failed[1], failed[2]] : null;
}

export async function validateRequest(
  { db, keys, issuer }: { db: Queryable; keys: KeyStore; issuer: string },
  input: unknown,
): Promise<Validation> {
  // The client and address come first: until both check out, never redirect.
  const target = z.object({ client_id: z.string(), redirect_uri: z.string() }).safeParse(input);
  if (!target.success) return { kind: 'page', message: 'client_id or redirect_uri is missing.' };
  const redirectUri = target.data.redirect_uri;
  const client = await findClient(db, target.data.client_id);
  if (!client) return { kind: 'page', message: 'This app is not registered here.' };
  if (!client.redirectUris.includes(redirectUri)) {
    return { kind: 'page', message: 'The redirect_uri is not registered for this app.' };
  }

  const state = z.object({ state: z.string() }).safeParse(input).data?.state;
  const fail = (error: string, description: string): Validation => ({
    kind: 'redirect',
    url: redirectBack(issuer, redirectUri, state, { error, error_description: description }),
  });

  const parsed = paramsSchema.safeParse(input);
  if (!parsed.success) {
    const names = [...new Set(parsed.error.issues.map((issue) => issue.path.join('.')))].join(', ');
    return fail('invalid_request', `Invalid or repeated: ${names}`);
  }
  const params = parsed.data;
  const problem = findProblem(params, client);
  if (problem) return fail(...problem);

  let hintedUserId: string | undefined;
  if (params.id_token_hint) {
    const hint = await keys
      .verify('JWT', params.id_token_hint, { allowExpired: true })
      .catch(() => undefined);
    if (!hint) return fail('invalid_request', 'id_token_hint is not valid');
    hintedUserId = hint.sub;
  }

  const requested = params.scope?.split(' ') ?? [];
  return {
    kind: 'ok',
    request: {
      params,
      client,
      redirectUri,
      scope: SUPPORTED_SCOPES.filter((scope) => requested.includes(scope)).join(' '),
      prompts: params.prompt?.split(' ') ?? [],
      hintedUserId,
    },
  };
}

export type Decision =
  | { readonly kind: 'issue_code'; readonly session: Session }
  | { readonly kind: 'sign_in' }
  | { readonly kind: 'error'; readonly error: string; readonly description: string };

/**
 * `askedAt` is when a saved request first arrived. A sign-in after that moment
 * satisfies prompt=login and max_age, so the user isn't asked again in a loop.
 */
export function decide(
  request: AuthorizationRequest,
  session: Session | undefined,
  askedAt: Date | undefined,
  now = new Date(),
): Decision {
  const justSignedIn = Boolean(session && askedAt && session.authTime >= askedAt);
  const wrongUser = Boolean(
    session && request.hintedUserId && session.userId !== request.hintedUserId,
  );
  if (justSignedIn && wrongUser) {
    return { kind: 'error', error: 'login_required', description: 'A different user signed in' };
  }

  const mustAsk = request.prompts.some((prompt) => prompt === 'login' || prompt === 'select_account');
  const maxAge = request.params.max_age;
  const tooOld =
    session !== undefined &&
    maxAge !== undefined &&
    now.getTime() - session.authTime.getTime() > Number(maxAge) * 1000;

  if (session && !wrongUser && (justSignedIn || (!mustAsk && !tooOld))) {
    return { kind: 'issue_code', session };
  }
  if (request.prompts.includes('none')) {
    return { kind: 'error', error: 'login_required', description: 'The user must sign in' };
  }
  return { kind: 'sign_in' };
}

export async function saveRequest(db: Queryable, params: Params): Promise<string> {
  const { rows } = await db.query<{ id: string }>(
    `INSERT INTO authorization_requests (params, expires_at)
     VALUES ($1, now() + make_interval(mins => $2)) RETURNING id`,
    [params, REQUEST_MINUTES],
  );
  const id = rows[0]?.id;
  if (!id) throw new Error('Authorization request was not saved');
  return id;
}

export async function loadRequest(
  db: Queryable,
  id: unknown,
): Promise<{ id: string; params: Params; askedAt: Date } | undefined> {
  const parsed = z.uuid().safeParse(id);
  if (!parsed.success) return undefined;
  const { rows } = await db.query<{ id: string; params: Params; askedAt: Date }>(
    `SELECT id, params, created_at AS "askedAt" FROM authorization_requests
     WHERE id = $1 AND expires_at > now()`,
    [parsed.data],
  );
  return rows[0];
}

export async function issueCode(
  db: Queryable,
  request: AuthorizationRequest,
  session: Session,
): Promise<string> {
  const code = randomToken();
  await db.query(
    `INSERT INTO auth_codes (code_hash, client_id, session_id, redirect_uri, scope, nonce, code_challenge, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8))`,
    [
      sha256(code),
      request.client.id,
      session.id,
      request.redirectUri,
      request.scope,
      request.params.nonce,
      request.params.code_challenge,
      CODE_SECONDS,
    ],
  );
  return code;
}
