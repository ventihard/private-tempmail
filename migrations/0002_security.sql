ALTER TABLE emails ADD COLUMN auth_status TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE emails ADD COLUMN sender_header TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_emails_sender_received ON emails (sender, received_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_emails_message_id_unique
  ON emails (message_id)
  WHERE message_id != '';
