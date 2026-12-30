-- Up Migration
CREATE TABLE passkeys (
  credential_id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  public_key bytea NOT NULL,
  counter bigint NOT NULL,
  transports text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX passkeys_user ON passkeys (user_id);

-- One pending challenge per browser. user_id is set when adding a passkey.
CREATE TABLE passkey_challenges (
  browser_hash text PRIMARY KEY,
  challenge text NOT NULL,
  user_id uuid REFERENCES users ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);

-- Down Migration
DROP TABLE passkey_challenges, passkeys;
