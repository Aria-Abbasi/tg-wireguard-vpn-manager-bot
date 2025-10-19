PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY,
    username TEXT,
    first_name TEXT,
    is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    owner_id INTEGER NOT NULL,
    public_key TEXT NOT NULL UNIQUE,
    private_key_enc TEXT NOT NULL,
    preshared_key_enc TEXT,
    address_v4 TEXT NOT NULL,
    address_v6 TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    is_guest INTEGER NOT NULL DEFAULT 0 CHECK (is_guest IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT,
    last_handshake INTEGER,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    CHECK (is_guest = 0 OR expires_at IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_peers_owner ON peers (owner_id);
CREATE INDEX IF NOT EXISTS idx_peers_active ON peers (revoked_at, enabled);
CREATE INDEX IF NOT EXISTS idx_peers_expiry ON peers (is_guest, expires_at);

CREATE TABLE IF NOT EXISTS ip_allocations (
    ip TEXT PRIMARY KEY,
    family TEXT NOT NULL CHECK (family IN ('ipv4', 'ipv6')),
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    allocated_at TEXT NOT NULL,
    UNIQUE (peer_id, family)
);

CREATE INDEX IF NOT EXISTS idx_ip_allocations_peer ON ip_allocations (peer_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log (created_at);
CREATE INDEX IF NOT EXISTS idx_audit_peer ON audit_log (peer_id);

CREATE TABLE IF NOT EXISTS app_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
