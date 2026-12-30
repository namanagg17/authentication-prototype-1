import type { Queryable } from './db.js';

export type SecurityEventType =
  | 'sign_in'
  | 'sign_in_failed'
  | 'sign_out'
  | 'sign_out_everywhere'
  | 'passkey_added'
  | 'passkey_removed'
  | 'client_auth_failed'
  | 'code_reused'
  | 'refresh_token_replayed'
  | 'refresh_token_wrong_client';

export interface SecurityEvent {
  readonly type: SecurityEventType;
  readonly ip?: string | undefined;
  readonly userId?: string | undefined;
  readonly clientId?: string | undefined;
  readonly grantId?: string | undefined;
}

export async function recordEvent(db: Queryable, event: SecurityEvent): Promise<void> {
  await db.query(
    `INSERT INTO security_events (type, user_id, client_id, grant_id, ip) VALUES ($1, $2, $3, $4, $5)`,
    [event.type, event.userId, event.clientId, event.grantId, event.ip],
  );
  // One JSON line per event, which the production alarms search for.
  console.log(
    JSON.stringify({ securityEvent: event.type, clientId: event.clientId, grantId: event.grantId }),
  );
}
