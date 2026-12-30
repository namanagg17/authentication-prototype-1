-- Up Migration
CREATE TABLE clients (
  id text PRIMARY KEY,
  name text NOT NULL,
  secret_hash text NOT NULL,
  redirect_uris text[] NOT NULL,
  post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
  require_pkce boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- The public half only. Private keys never enter the database.
CREATE TABLE signing_keys (
  kid text PRIMARY KEY,
  public_jwk jsonb NOT NULL,
  status text NOT NULL CHECK (status IN ('next', 'active', 'retired')),
  created_at timestamptz NOT NULL DEFAULT now(),
  retired_at timestamptz
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (status) WHERE status = 'active';

-- A browser signed in to this provider.
CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash text NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  user_agent text NOT NULL,
  auth_time timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX sessions_user ON sessions (user_id);

-- An /authorize request waiting for the user to sign in.
CREATE TABLE authorization_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  params jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

-- One app's access to one user: the "family" every refresh token belongs to.
-- Revoking this row cancels all of its tokens at once.
CREATE TABLE grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  session_id uuid REFERENCES sessions ON DELETE SET NULL,
  scope text NOT NULL,
  auth_time timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_reason text
);
CREATE INDEX grants_user ON grants (user_id);
CREATE INDEX grants_session ON grants (session_id);

-- Used codes are kept, so a second use can be traced to the tokens it produced.
CREATE TABLE auth_codes (
  code_hash text PRIMARY KEY,
  client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
  session_id uuid NOT NULL REFERENCES sessions ON DELETE CASCADE,
  redirect_uri text NOT NULL,
  scope text NOT NULL,
  nonce text,
  code_challenge text,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  grant_id uuid REFERENCES grants ON DELETE CASCADE
);
CREATE INDEX auth_codes_session ON auth_codes (session_id);
CREATE INDEX auth_codes_grant ON auth_codes (grant_id);

CREATE TABLE refresh_tokens (
  token_hash text PRIMARY KEY,
  grant_id uuid NOT NULL REFERENCES grants ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  rotated_at timestamptz
);
-- The database itself guarantees one usable token per family.
CREATE UNIQUE INDEX refresh_tokens_one_current ON refresh_tokens (grant_id) WHERE rotated_at IS NULL;
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

-- An emailed code, tied to the browser that asked for it.
CREATE TABLE login_codes (
  browser_hash text PRIMARY KEY,
  email text NOT NULL,
  code_hash text NOT NULL,
  request_id uuid REFERENCES authorization_requests ON DELETE SET NULL,
  attempts integer NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL
);

CREATE TABLE security_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  type text NOT NULL,
  user_id uuid REFERENCES users ON DELETE SET NULL,
  client_id text,
  grant_id uuid,
  ip text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX security_events_grant ON security_events (grant_id);
CREATE INDEX security_events_created ON security_events (created_at);

CREATE TABLE rate_limits (
  key text NOT NULL,
  window_start timestamptz NOT NULL,
  window_seconds integer NOT NULL,
  count integer NOT NULL,
  PRIMARY KEY (key, window_start)
);

-- Down Migration
DROP TABLE rate_limits, security_events, login_codes, refresh_tokens, auth_codes, grants,
  authorization_requests, sessions, signing_keys, clients;
