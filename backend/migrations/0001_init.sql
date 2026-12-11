-- Pity schema. The server stores ciphertext and hashes only; see docs/design.md §2.2.
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  kdf TEXT NOT NULL,
  salt TEXT NOT NULL,
  auth_hash TEXT NOT NULL,
  recovery_auth_hash TEXT NOT NULL,
  wrapped_by_password TEXT NOT NULL,
  wrapped_by_recovery TEXT NOT NULL,
  public_key TEXT NOT NULL,
  wrapped_private_key TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('session', 'recovery')),
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_account ON sessions(account_id);

CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT INTO counters (name, value) VALUES ('rev', 0);

CREATE TABLE shares (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);

CREATE TABLE share_members (
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  sealed_key TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  joined_rev INTEGER NOT NULL,
  PRIMARY KEY (share_id, account_id)
);
CREATE INDEX share_members_account ON share_members(account_id);

CREATE TABLE items (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  share_id TEXT REFERENCES shares(id),
  rev INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  wrapped_key TEXT,
  ciphertext TEXT,
  updated_at INTEGER NOT NULL
);
CREATE INDEX items_owner_rev ON items(owner_id, rev);
CREATE INDEX items_share_rev ON items(share_id, rev);

CREATE TABLE login_attempts (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);
