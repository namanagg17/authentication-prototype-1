-- Up Migration
-- Set only for throwaway accounts made by the demo page.
ALTER TABLE users ADD COLUMN demo_expires_at timestamptz;
CREATE INDEX users_demo ON users (demo_expires_at) WHERE demo_expires_at IS NOT NULL;

-- The app the demo page plays. The secret hash matches nothing, so no one can sign in as it.
INSERT INTO clients (id, name, secret_hash, redirect_uris) VALUES ('replay-demo', 'Replay demo', 'none', '{}');

-- Down Migration
DELETE FROM users WHERE demo_expires_at IS NOT NULL;
DELETE FROM clients WHERE id = 'replay-demo';
ALTER TABLE users DROP COLUMN demo_expires_at;
