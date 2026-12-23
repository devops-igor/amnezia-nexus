-- PRAGMAs & Initialization
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
PRAGMA synchronous=NORMAL;

-- 1. Servers Table
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    ssh_user TEXT,
    ssh_port INTEGER DEFAULT 22,
    ssh_pass TEXT,
    ssh_key TEXT,
    protocols TEXT,
    created_at TEXT,
    provider_absent_at TEXT NOT NULL DEFAULT ''
);

-- 2. Users Table
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT,
    telegramId TEXT,
    description TEXT,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    enabled INTEGER NOT NULL DEFAULT 1,
    traffic_limit INTEGER DEFAULT 0,
    traffic_used INTEGER DEFAULT 0,
    traffic_total INTEGER DEFAULT 0,
    traffic_total_rx INTEGER DEFAULT 0,
    traffic_total_tx INTEGER DEFAULT 0,
    monthly_rx INTEGER DEFAULT 0,
    monthly_tx INTEGER DEFAULT 0,
    monthly_reset_at TEXT,
    traffic_reset_strategy TEXT DEFAULT 'never',
    share_enabled INTEGER DEFAULT 0,
    share_token TEXT,
    share_password_hash TEXT,
    share_protection_pending INTEGER NOT NULL DEFAULT 0,
    remnawave_uuid TEXT,
    created_at TEXT,
    last_reset_at TEXT,
    expiration_date TEXT,
    expires_at TEXT,
    awg_mimicry TEXT DEFAULT 'auto',
    password_change_required INTEGER NOT NULL DEFAULT 0,
    session_version INTEGER NOT NULL DEFAULT 1,
    limits TEXT
);

-- 3. User Connections Table
CREATE TABLE IF NOT EXISTS user_connections (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    client_id TEXT,
    name TEXT,
    awg_mimicry TEXT DEFAULT 'auto',
    client_params TEXT DEFAULT '{}',
    last_rx INTEGER DEFAULT 0,
    last_tx INTEGER DEFAULT 0,
    traffic_delta_rx INTEGER DEFAULT 0,
    traffic_delta_tx INTEGER DEFAULT 0,
    traffic_total_rx INTEGER DEFAULT 0,
    traffic_total_tx INTEGER DEFAULT 0,
    traffic_total INTEGER DEFAULT 0,
    created_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 4. Connection Creation Rate Limiting Log
CREATE TABLE IF NOT EXISTS connection_creation_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- 5. Dynamic Application Settings
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- 6. Migration Flags
CREATE TABLE IF NOT EXISTS migration_flags (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- 7. Known SSH Host Key Fingerprints
CREATE TABLE IF NOT EXISTS known_hosts (
    server_id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- 8. Historical Leaderboard Snapshots
CREATE TABLE IF NOT EXISTS leaderboard_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    year INTEGER NOT NULL,
    month INTEGER NOT NULL,
    username TEXT NOT NULL,
    rank INTEGER NOT NULL,
    download INTEGER NOT NULL,
    upload INTEGER NOT NULL,
    total INTEGER NOT NULL,
    snapshot_at TEXT NOT NULL,
    UNIQUE(year, month, username)
);

-- 9. Backend Tunnels (AWG, VLESS, NaiveProxy)
CREATE TABLE IF NOT EXISTS backend_tunnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    interface_name TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    private_key TEXT NOT NULL,
    probe_private_key TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'connecting',
    disable_reason TEXT NOT NULL DEFAULT '',
    state_version INTEGER NOT NULL DEFAULT 1,
    last_health_check TEXT,
    latency_ms INTEGER DEFAULT 0,
    active_connections INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'awg',
    protocol_params TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- 10. Active VPN Sessions
CREATE TABLE IF NOT EXISTS vpn_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    backend_tunnel_id INTEGER NOT NULL,
    peer_public_key TEXT NOT NULL UNIQUE,
    assigned_ip TEXT NOT NULL UNIQUE,
    connected_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    rx_bytes INTEGER DEFAULT 0,
    tx_bytes INTEGER DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'connected',
    connection_name TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (backend_tunnel_id) REFERENCES backend_tunnels(id) ON DELETE CASCADE
);

-- 11. AWG IP Allocations
CREATE TABLE IF NOT EXISTS awg_ip_allocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    client_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'allocated',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(server_id, ip)
);

-- 12. Peer Lifecycle Tracking
CREATE TABLE IF NOT EXISTS peer_lifecycle (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    client_id TEXT NOT NULL,
    name TEXT DEFAULT '',
    user_id TEXT DEFAULT NULL,
    status TEXT NOT NULL DEFAULT 'active', -- 'pending', 'active', 'failed'
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(server_id, protocol, client_id)
);

-- Portal notification events and durable delivery outbox (epic #785 phase 1).
-- Events are producer facts; deliveries are independent retry state so a
-- restart can resume an unfinished attempt without duplicating the event.
CREATE TABLE IF NOT EXISTS notification_events (
    id TEXT PRIMARY KEY,
    event_key TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id TEXT NOT NULL DEFAULT '',
    transition TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    recovery INTEGER NOT NULL DEFAULT 0,
    occurred_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 6,
    next_attempt_at TEXT NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    last_http_status INTEGER NOT NULL DEFAULT 0,
    force INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    delivered_at TEXT,
    FOREIGN KEY (event_id) REFERENCES notification_events(id) ON DELETE CASCADE
);

-- Durable producer observation state. Transition detection must survive a
-- restart, and a missing in-memory cache is not evidence of an outage.
CREATE TABLE IF NOT EXISTS notification_producer_state (
    producer TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    state TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (producer, entity_key)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_notification_events_occurred ON notification_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_notification_events_incident ON notification_events(incident_id, event_type);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due ON notification_deliveries(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_user_connections_user_id ON user_connections(user_id);
CREATE INDEX IF NOT EXISTS idx_user_connections_server_id ON user_connections(server_id);
CREATE INDEX IF NOT EXISTS idx_user_connections_client_id ON user_connections(client_id);
CREATE INDEX IF NOT EXISTS idx_creation_log_user_time ON connection_creation_log(user_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_users_share_token ON users(share_token);
CREATE INDEX IF NOT EXISTS idx_users_remnawave_uuid ON users(remnawave_uuid);
CREATE INDEX IF NOT EXISTS idx_backend_tunnels_server_id ON backend_tunnels(server_id);
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_user_id ON vpn_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_peer ON vpn_sessions(peer_public_key);
CREATE INDEX IF NOT EXISTS idx_awg_ip_allocations_server ON awg_ip_allocations(server_id);
CREATE INDEX IF NOT EXISTS idx_awg_ip_allocations_server_client ON awg_ip_allocations(server_id, client_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_awg_ip_allocations_server_client_active ON awg_ip_allocations(server_id, client_id) WHERE status = 'allocated';
CREATE INDEX IF NOT EXISTS idx_peer_lifecycle_server_proto ON peer_lifecycle(server_id, protocol);
CREATE INDEX IF NOT EXISTS idx_peer_lifecycle_status ON peer_lifecycle(status);

-- The effective provider-configuration version. Every write of the gigahost
-- settings bumps it in the same transaction as the setting itself, so an
-- association consent taken under one key can never be honored under another.
CREATE TABLE IF NOT EXISTS gigahost_config_epoch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO gigahost_config_epoch (id, epoch) VALUES (1, 0);

-- The one provider account association authority each administrator may hold.
-- A preview replaces the previous row in a single statement, and every binding
-- write requires this row (token, version, configuration identity and expiry) to
-- still match, inside the same statement that writes the server row.
CREATE TABLE IF NOT EXISTS gigahost_association_authority (
    admin TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    account TEXT NOT NULL,
    config_epoch INTEGER NOT NULL,
    config_generation INTEGER NOT NULL,
    config_scope TEXT NOT NULL,
    unlisted TEXT NOT NULL DEFAULT '[]',
    unstated_orders TEXT NOT NULL DEFAULT '[]',
    expires_at INTEGER NOT NULL
);

-- Portal credential principal history (issue #408). One row per client
-- credential (peer public key): the principal it was first authorized for.
--
-- This is deliberately NOT teardown evidence. The peer, its routing session,
-- its session row and its connection row are all removed when a client stops
-- being served, and none of them may be the only record that a human was
-- handed this private key: a released credential that keeps working upstream
-- would otherwise become assignable to a different principal once the
-- temporary evidence is gone. There is no expiry and no delete path for the
-- same reason: an "inactive period" long enough to expire the row is exactly
-- the window the record exists to close.
CREATE TABLE IF NOT EXISTS peer_credential_principals (
    peer_public_key TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    authorized_at TEXT NOT NULL
);

-- Imported CrUX country top lists (searchable reference data only).
--
-- Provenance lives on the per-country snapshot row; each entry joins to its
-- snapshot, so an entry cannot outlive the snapshot it was imported with and
-- cannot exist without one. Nothing in these tables authorizes a deployment
-- target or a network probe: imported origins are never auto-approved.
CREATE TABLE IF NOT EXISTS sni_catalog_snapshots (
    country TEXT PRIMARY KEY,
    snapshot TEXT NOT NULL,
    source_url TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    entry_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sni_catalog_entries (
    country TEXT NOT NULL,
    hostname TEXT NOT NULL,
    popularity_bucket INTEGER NOT NULL,
    PRIMARY KEY (country, hostname),
    FOREIGN KEY (country) REFERENCES sni_catalog_snapshots(country) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sni_catalog_entries_hostname ON sni_catalog_entries(hostname);

-- Persisted automatic Find Best SNIs run state.
--
-- One row per administrator-started automatic run. The server issues the
-- opaque run_id and owns the attempted hostname set and checked-batch count,
-- so continuation requests only name the run and cannot extend its budget.
-- A lease reserves the drawn batch while it is being scanned. Only an explicit
-- pre-check or no-work release may refund the reservation; uncertain or
-- post-start failures and expired leases keep it spent (an expired lease is
-- sealed as a checked batch whose reserved names stay attempted). Unused runs
-- expire after SNIAutoRunTTL and are pruned on run creation/claim; at most five
-- runs are retained per server, and a new run is refused with a typed limit
-- error (HTTP 429) while five retained runs still hold unexpired lease
-- protection.
CREATE TABLE IF NOT EXISTS sni_auto_scan_runs (
    run_id TEXT PRIMARY KEY,
    server_id INTEGER NOT NULL,
    country TEXT NOT NULL,
    attempted TEXT NOT NULL,
    batches INTEGER NOT NULL DEFAULT 0,
    lease_id TEXT NOT NULL DEFAULT '',
    lease_batch TEXT NOT NULL DEFAULT '[]',
    lease_until TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sni_auto_scan_runs_server ON sni_auto_scan_runs(server_id, last_used_at);

-- Scoped, bounded-retention scan evidence cache.
--
-- One row exists per (server, engine profile, deployment host, network
-- context, domain) and only for positively validated compatible evidence with
-- a positive bounded observation sample. Rows carry observed_at and expires_at;
-- a row past expires_at is reported stale and is pruned on the next write.
-- Configuration changes (profile, host, scan/resolver context) select a new
-- scope key, so old rows are never read for the changed configuration.
CREATE TABLE IF NOT EXISTS sni_evidence_cache (
    server_id INTEGER NOT NULL,
    engine_profile TEXT NOT NULL,
    deployment_host TEXT NOT NULL,
    network_context TEXT NOT NULL,
    domain TEXT NOT NULL,
    status TEXT NOT NULL,
    compatibility TEXT NOT NULL,
    resolved_ips TEXT NOT NULL,
    tls13 INTEGER NOT NULL,
    curve TEXT NOT NULL DEFAULT '',
    x25519 INTEGER NOT NULL,
    alpn TEXT NOT NULL DEFAULT '',
    alpn_h2 INTEGER NOT NULL,
    negotiation_measured INTEGER NOT NULL,
    cert_chain_bytes INTEGER,
    pq_capable INTEGER,
    group_unobserved INTEGER NOT NULL,
    observation_count INTEGER NOT NULL,
    success_count INTEGER NOT NULL,
    success_rate REAL NOT NULL,
    median_ms INTEGER,
    min_ms INTEGER,
    max_ms INTEGER,
    measured_at TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (server_id, engine_profile, deployment_host, network_context, domain)
);

CREATE INDEX IF NOT EXISTS idx_sni_evidence_cache_expires_at ON sni_evidence_cache(expires_at);

-- Explicit per-server scan target authorizations.
--
-- One row exists per (server, domain) only after an administrator explicitly
-- authorized that named catalog hostname for that server and attested that
-- permission was obtained from the domain owner. Country and snapshot record
-- the retained catalog provenance the authorization was made from; the record
-- survives later snapshot changes until revoked. Server_host and
-- host_fingerprint bind the grant to the observed managed host identity, so a
-- host change or verified fingerprint change makes the old row inactive until
-- explicit re-authorization replaces it. permission_confirmed is the stored
-- operator attestation marker (1) and defaults to 0 for pre-existing rows,
-- which therefore require re-confirmation. Importing, searching or refreshing
-- the catalog creates no row here.
CREATE TABLE IF NOT EXISTS sni_server_authorizations (
    server_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    country TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    server_host TEXT NOT NULL DEFAULT '',
    host_fingerprint TEXT NOT NULL DEFAULT '',
    permission_confirmed INTEGER NOT NULL DEFAULT 0,
    authorized_at TEXT NOT NULL,
    PRIMARY KEY (server_id, domain),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- The generation survives a revoke that leaves no active authorizations.
CREATE TABLE IF NOT EXISTS sni_server_authorization_generations (
    server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    generation INTEGER NOT NULL
);
