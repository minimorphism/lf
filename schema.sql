CREATE TABLE IF NOT EXISTS spent_pow (
    pow_key TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spent_pow_exp ON spent_pow(expires_at);

CREATE TABLE IF NOT EXISTS username_registry (
    d_tag TEXT PRIMARY KEY,
    owner_pubkey_hash TEXT NOT NULL,
    genesis_event_id TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    latest_sequence INTEGER NOT NULL DEFAULT 1,
    latest_payload_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nostr_events (
    id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    server_received_at INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    d_tag TEXT NOT NULL,
    t_tag TEXT,
    owner_pubkey_hash TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    event_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upload_sessions (
    upload_id TEXT PRIMARY KEY,
    owner_pubkey_hash TEXT NOT NULL,
    record_sha256 TEXT NOT NULL,
    total_size INTEGER NOT NULL,
    total_chunks INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS upload_chunks (
    upload_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    data_b64 TEXT NOT NULL,
    PRIMARY KEY (upload_id, chunk_index)
);

CREATE TABLE IF NOT EXISTS ipfs_records (
    cid TEXT PRIMARY KEY,
    owner_pubkey_hash TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_d_tag ON nostr_events(d_tag, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_t_tag ON nostr_events(t_tag, created_at DESC);
