-- Rhenium Mail Gateway: initial schema (migration 0001)
--
-- Conventions
--   * Every table is STRICT. Booleans are INTEGER constrained to 0/1.
--   * Timestamps are INTEGER Unix epoch milliseconds, UTC (column suffix *_at).
--   * Secret material is never stored in clear. Columns ending in *_secret_id
--     reference rows in `secrets`, which hold AES-256-GCM ciphertext sealed by
--     the vault (internal/vault) with the key in /etc/rhenium/master.key.
--   * Password and credential hashes are Argon2id PHC strings
--     ($argon2id$v=19$m=...,t=...,p=...$salt$hash).
--   * Token hashes (sessions, API tokens, CSRF) are SHA-256 digests of
--     256-bit random tokens; the tokens themselves are never persisted.
--   * Connection pragmas (journal_mode=WAL, synchronous=FULL, foreign_keys=ON,
--     busy_timeout, temp_store=MEMORY) are applied by internal/store when the
--     connection is opened, not here.
--   * The migration runner records applied versions in `schema_migrations`,
--     which it creates itself before running this file.

------------------------------------------------------------------------------
-- Instance and runtime settings
------------------------------------------------------------------------------

-- Singleton row describing this installation.
CREATE TABLE instance (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    instance_id         TEXT    NOT NULL,              -- random UUID; used in loop-detection trace header and alert payloads
    created_at          INTEGER NOT NULL,
    setup_completed_at  INTEGER                        -- NULL until first-run onboarding finishes
) STRICT;

-- Runtime settings editable from the Web UI / API. Bootstrap settings that
-- require a restart (listeners, paths, TLS files) live in rhenium.yaml instead.
-- A missing key means "use the compiled-in default".
CREATE TABLE settings (
    key         TEXT    PRIMARY KEY,                   -- e.g. 'retention.delivery_log_days'
    value       TEXT    NOT NULL CHECK (json_valid(value)),
    updated_at  INTEGER NOT NULL,
    updated_by  INTEGER REFERENCES admin_users(id) ON DELETE SET NULL
) STRICT;

------------------------------------------------------------------------------
-- Encrypted secret store
------------------------------------------------------------------------------

-- All secrets at rest: upstream credentials, DKIM private keys, TOTP seeds,
-- webhook URLs and signing keys, TLS private keys, the ACME account key,
-- and the internal data keys for the audit chain and recovery-code hashing.
-- Sealed with a key-encryption key derived from the master key, so rotating the
-- master key re-seals these rows without invalidating audit MACs.
-- AAD = "rhenium/v1/secret/" || id || "/" || purpose, which binds each
-- ciphertext to its row so ciphertexts cannot be swapped between rows.
CREATE TABLE secrets (
    id          TEXT    PRIMARY KEY,                   -- ULID, generated before sealing so it can be part of the AAD
    purpose     TEXT    NOT NULL CHECK (purpose IN (
                    'vault.canary', 'audit.mac_key', 'recovery.hmac_key',
                    'upstream.password', 'dkim.private_key', 'totp.seed',
                    'webhook.url', 'webhook.signing_key', 'tls.private_key', 'acme.account_key')),
    key_id      TEXT    NOT NULL,                      -- fingerprint of the master key that sealed it (rotation tracking)
    nonce       BLOB    NOT NULL CHECK (length(nonce) = 12),
    ciphertext  BLOB    NOT NULL,                      -- GCM ciphertext || 16-byte tag
    created_at  INTEGER NOT NULL,
    rotated_at  INTEGER
) STRICT;

CREATE INDEX ix_secrets_key_id ON secrets(key_id);

------------------------------------------------------------------------------
-- Administrators, sessions, API tokens
------------------------------------------------------------------------------

CREATE TABLE admin_users (
    id                       INTEGER PRIMARY KEY,
    username                 TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    display_name             TEXT    NOT NULL DEFAULT '',
    role                     TEXT    NOT NULL CHECK (role IN ('admin', 'operator', 'auditor')),
    password_hash            TEXT    NOT NULL,         -- Argon2id PHC string
    password_changed_at      INTEGER NOT NULL,
    must_change_password     INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    totp_secret_id           TEXT    REFERENCES secrets(id) ON DELETE SET NULL,
    totp_enabled_at          INTEGER,                  -- NULL = 2FA not enrolled
    totp_last_step           INTEGER,                  -- last accepted RFC 6238 time step (replay protection)
    failed_logins            INTEGER NOT NULL DEFAULT 0,
    locked_until             INTEGER,
    last_login_at            INTEGER,
    last_login_ip            TEXT,
    theme                    TEXT    NOT NULL DEFAULT 'system' CHECK (theme IN ('system', 'dark', 'light')),
    disabled_at              INTEGER,
    created_at               INTEGER NOT NULL,
    updated_at               INTEGER NOT NULL,
    CHECK (totp_enabled_at IS NULL OR totp_secret_id IS NOT NULL)
) STRICT;

-- Single-use recovery codes issued at TOTP enrollment.
CREATE TABLE recovery_codes (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    code_hash   BLOB    NOT NULL,                      -- HMAC-SHA256(vault-derived key, normalized code)
    created_at  INTEGER NOT NULL,
    used_at     INTEGER
) STRICT;

CREATE INDEX ix_recovery_codes_user ON recovery_codes(user_id);

CREATE TABLE sessions (
    id_hash              BLOB    PRIMARY KEY CHECK (length(id_hash) = 32),  -- SHA-256 of the cookie token
    user_id              INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    csrf_hash            BLOB    NOT NULL CHECK (length(csrf_hash) = 32),
    mfa_satisfied        INTEGER NOT NULL DEFAULT 0 CHECK (mfa_satisfied IN (0, 1)),
    step_up_until        INTEGER,                      -- recent re-authentication window for sensitive actions
    created_at           INTEGER NOT NULL,
    last_seen_at         INTEGER NOT NULL,
    idle_expires_at      INTEGER NOT NULL,
    absolute_expires_at  INTEGER NOT NULL,
    remote_ip            TEXT    NOT NULL,
    user_agent           TEXT    NOT NULL DEFAULT ''
) STRICT, WITHOUT ROWID;

CREATE INDEX ix_sessions_user ON sessions(user_id);
CREATE INDEX ix_sessions_expiry ON sessions(absolute_expires_at);

-- Bearer tokens for automation and Prometheus scraping. Format: rhn_<43 chars>.
CREATE TABLE api_tokens (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL,
    prefix        TEXT    NOT NULL UNIQUE,             -- first 12 chars, shown in the UI to identify the token
    token_hash    BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    scopes        TEXT    NOT NULL CHECK (json_valid(scopes)),  -- e.g. ["metrics:read","api:read"]
    created_by    INTEGER REFERENCES admin_users(id) ON DELETE SET NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER,
    last_used_at  INTEGER,
    last_used_ip  TEXT,
    revoked_at    INTEGER
) STRICT;

------------------------------------------------------------------------------
-- Relay clients (internal systems allowed to submit mail)
------------------------------------------------------------------------------

-- Nullable policy columns mean "inherit the global protection defaults".
CREATE TABLE relay_clients (
    id                      INTEGER PRIMARY KEY,
    name                    TEXT    NOT NULL UNIQUE COLLATE NOCASE,   -- e.g. 'Hypervisor Cluster'
    description             TEXT    NOT NULL DEFAULT '',
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),

    -- Authentication: credentials, source network, or both combined.
    auth_mode               TEXT    NOT NULL CHECK (auth_mode IN ('credentials', 'network', 'both')),
    smtp_username           TEXT    UNIQUE COLLATE NOCASE,
    smtp_password_hash      TEXT,                                    -- Argon2id PHC string
    credentials_rotated_at  INTEGER,

    -- Transport security. 'plaintext_allowed' is a flagged legacy exception and
    -- is only honoured for sessions originating from this client's networks.
    tls_policy              TEXT    NOT NULL DEFAULT 'required'
                                    CHECK (tls_policy IN ('required', 'plaintext_allowed')),

    -- 'sandbox' accepts, inspects and logs messages without relaying them.
    delivery_mode           TEXT    NOT NULL DEFAULT 'relay' CHECK (delivery_mode IN ('relay', 'sandbox')),

    -- Sender and header rewriting for appliances that emit invalid senders
    -- (e.g. root@node01.local). 'invalid_only' rewrites when the domain is not
    -- a resolvable public FQDN or is not covered by the allowed senders.
    rewrite_envelope_mode   TEXT    NOT NULL DEFAULT 'off'
                                    CHECK (rewrite_envelope_mode IN ('off', 'invalid_only', 'always')),
    rewrite_envelope_from   TEXT,
    rewrite_header_mode     TEXT    NOT NULL DEFAULT 'off'
                                    CHECK (rewrite_header_mode IN ('off', 'invalid_only', 'always')),
    rewrite_header_from     TEXT,
    rewrite_display_name    TEXT,                                    -- e.g. 'Storage Array (DC1)'
    preserve_reply_to       INTEGER NOT NULL DEFAULT 1 CHECK (preserve_reply_to IN (0, 1)),

    -- Limits and protection overrides (NULL = inherit global default).
    max_message_bytes       INTEGER CHECK (max_message_bytes IS NULL OR max_message_bytes > 0),
    max_recipients          INTEGER CHECK (max_recipients IS NULL OR max_recipients > 0),
    rate_per_minute         INTEGER CHECK (rate_per_minute IS NULL OR rate_per_minute >= 0),
    rate_per_hour           INTEGER CHECK (rate_per_hour IS NULL OR rate_per_hour >= 0),
    rate_per_day            INTEGER CHECK (rate_per_day IS NULL OR rate_per_day >= 0),
    dup_window_seconds      INTEGER CHECK (dup_window_seconds IS NULL OR dup_window_seconds > 0),
    dup_threshold           INTEGER CHECK (dup_threshold IS NULL OR dup_threshold > 0),
    dup_action              TEXT    CHECK (dup_action IS NULL OR dup_action IN ('suppress', 'defer', 'reject')),
    breaker_action          TEXT    CHECK (breaker_action IS NULL OR breaker_action IN ('quarantine', 'defer', 'reject')),

    route_id                INTEGER REFERENCES routes(id) ON DELETE SET NULL,  -- pin this client to a route
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,

    CHECK (auth_mode = 'network' OR (smtp_username IS NOT NULL AND smtp_password_hash IS NOT NULL)),
    CHECK (rewrite_envelope_mode = 'off' OR rewrite_envelope_from IS NOT NULL),
    CHECK (rewrite_header_mode = 'off' OR rewrite_header_from IS NOT NULL)
) STRICT;

-- Source networks (IPv4/IPv6 CIDR, normalized by the application).
CREATE TABLE relay_client_networks (
    id          INTEGER PRIMARY KEY,
    client_id   INTEGER NOT NULL REFERENCES relay_clients(id) ON DELETE CASCADE,
    cidr        TEXT    NOT NULL,                      -- e.g. '10.20.0.0/24', 'fd00:10::/64'
    note        TEXT    NOT NULL DEFAULT '',
    UNIQUE (client_id, cidr)
) STRICT;

CREATE INDEX ix_client_networks_cidr ON relay_client_networks(cidr);

-- Allowed senders (anti-spoofing). Checked against the effective sender after rewriting.
CREATE TABLE relay_client_senders (
    id          INTEGER PRIMARY KEY,
    client_id   INTEGER NOT NULL REFERENCES relay_clients(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('address', 'domain', 'subdomains')),
    pattern     TEXT    NOT NULL COLLATE NOCASE,       -- 'alerts@example.com' | 'example.com'
    UNIQUE (client_id, kind, pattern)
) STRICT;

-- Optional recipient restrictions. No rows = any recipient permitted.
CREATE TABLE relay_client_recipients (
    id          INTEGER PRIMARY KEY,
    client_id   INTEGER NOT NULL REFERENCES relay_clients(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('address', 'domain', 'subdomains')),
    pattern     TEXT    NOT NULL COLLATE NOCASE,
    UNIQUE (client_id, kind, pattern)
) STRICT;

------------------------------------------------------------------------------
-- Upstream smart hosts, routing, DKIM
------------------------------------------------------------------------------

CREATE TABLE upstreams (
    id                  INTEGER PRIMARY KEY,
    name                TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    host                TEXT    NOT NULL,
    port                INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    tls_mode            TEXT    NOT NULL DEFAULT 'starttls' CHECK (tls_mode IN ('implicit', 'starttls', 'none')),
    tls_verify          INTEGER NOT NULL DEFAULT 1 CHECK (tls_verify IN (0, 1)),
    tls_server_name     TEXT,                          -- override SNI / verification name
    tls_ca_pem          TEXT,                          -- private CA bundle for internal PKI
    tls_pin_sha256      TEXT,                          -- optional SPKI pin (base64)
    auth_mechanism      TEXT    NOT NULL DEFAULT 'none' CHECK (auth_mechanism IN ('none', 'plain', 'login')),
    auth_username       TEXT,
    auth_secret_id      TEXT    REFERENCES secrets(id) ON DELETE SET NULL,
    helo_name           TEXT,                          -- defaults to the instance hostname
    max_connections     INTEGER NOT NULL DEFAULT 4 CHECK (max_connections BETWEEN 1 AND 64),
    rate_per_minute     INTEGER CHECK (rate_per_minute IS NULL OR rate_per_minute > 0),  -- honour provider throttles
    rate_per_hour       INTEGER CHECK (rate_per_hour IS NULL OR rate_per_hour > 0),
    connect_timeout_ms  INTEGER NOT NULL DEFAULT 15000,
    command_timeout_ms  INTEGER NOT NULL DEFAULT 60000,
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    CHECK (auth_mechanism = 'none' OR (auth_username IS NOT NULL AND auth_secret_id IS NOT NULL)),
    CHECK (auth_mechanism = 'none' OR tls_mode <> 'none')            -- never send credentials in clear
) STRICT;

-- Health state maintained by passive delivery outcomes and active probes.
CREATE TABLE upstream_health (
    upstream_id           INTEGER PRIMARY KEY REFERENCES upstreams(id) ON DELETE CASCADE,
    state                 TEXT    NOT NULL DEFAULT 'unknown' CHECK (state IN ('unknown', 'up', 'degraded', 'down')),
    consecutive_failures  INTEGER NOT NULL DEFAULT 0,
    last_success_at       INTEGER,
    last_failure_at       INTEGER,
    last_error            TEXT,
    last_checked_at       INTEGER,
    state_changed_at      INTEGER
) STRICT;

-- Routes select an ordered list of upstreams (primary + fallbacks).
-- Evaluation order: client-pinned route, then lowest priority value among
-- enabled matching routes, then the default route.
CREATE TABLE routes (
    id                     INTEGER PRIMARY KEY,
    name                   TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    priority               INTEGER NOT NULL DEFAULT 100,
    match_type             TEXT    NOT NULL CHECK (match_type IN ('default', 'recipient_domain', 'sender_domain', 'client')),
    match_value            TEXT    COLLATE NOCASE,     -- domain, '*.domain', or client name; NULL for default
    failover_on_permanent  INTEGER NOT NULL DEFAULT 0 CHECK (failover_on_permanent IN (0, 1)),
    enabled                INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    CHECK ((match_type = 'default') = (match_value IS NULL))
) STRICT;

CREATE UNIQUE INDEX ux_routes_single_default ON routes(match_type) WHERE match_type = 'default';
CREATE INDEX ix_routes_match ON routes(match_type, match_value) WHERE enabled = 1;

CREATE TABLE route_targets (
    route_id     INTEGER NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
    position     INTEGER NOT NULL CHECK (position >= 0),          -- 0 = primary
    upstream_id  INTEGER NOT NULL REFERENCES upstreams(id) ON DELETE RESTRICT,
    PRIMARY KEY (route_id, position),
    UNIQUE (route_id, upstream_id)
) STRICT, WITHOUT ROWID;

-- DKIM keys. Several keys may be active for one domain (dual RSA + Ed25519
-- signing per RFC 8463); 'staged' keys are published in DNS ahead of rotation.
CREATE TABLE dkim_keys (
    id                     INTEGER PRIMARY KEY,
    domain                 TEXT    NOT NULL COLLATE NOCASE,
    selector               TEXT    NOT NULL,
    algorithm              TEXT    NOT NULL CHECK (algorithm IN ('rsa-2048', 'ed25519')),
    private_key_secret_id  TEXT    NOT NULL REFERENCES secrets(id) ON DELETE RESTRICT,
    public_key             TEXT    NOT NULL,           -- base64 value for the p= tag
    status                 TEXT    NOT NULL DEFAULT 'staged' CHECK (status IN ('staged', 'active', 'retired')),
    dns_verified_at        INTEGER,
    created_at             INTEGER NOT NULL,
    activated_at           INTEGER,
    retired_at             INTEGER,
    UNIQUE (domain, selector)
) STRICT;

CREATE INDEX ix_dkim_active ON dkim_keys(domain) WHERE status = 'active';

------------------------------------------------------------------------------
-- Queue index (message bodies live in /var/lib/rhenium/queue/)
------------------------------------------------------------------------------

CREATE TABLE messages (
    id                      TEXT    PRIMARY KEY,       -- ULID; also the spool file name and SMTP queue id
    client_id               INTEGER REFERENCES relay_clients(id) ON DELETE RESTRICT,  -- NULL only for system messages
    state                   TEXT    NOT NULL CHECK (state IN (
                                'queued', 'delivering', 'deferred', 'delivered', 'failed',
                                'dlq', 'sandboxed', 'quarantined')),
    is_system               INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),  -- admin alerts, test emails (own worker lane)
    pinned_upstream_id      INTEGER REFERENCES upstreams(id) ON DELETE SET NULL,      -- alert bypass: this upstream only, no routing

    received_at             INTEGER NOT NULL,
    remote_ip               TEXT    NOT NULL,
    tls_version             TEXT,                      -- NULL = plaintext session
    envelope_from           TEXT    NOT NULL,          -- effective (post-rewrite); '' for null reverse-path
    original_envelope_from  TEXT    NOT NULL,
    header_from             TEXT,
    subject                 TEXT,                      -- truncated to 256 chars; NULL when subject logging is disabled
    message_id_header       TEXT,
    size_bytes              INTEGER NOT NULL CHECK (size_bytes >= 0),
    body_sha256             BLOB    NOT NULL CHECK (length(body_sha256) = 32),
    spool_path              TEXT    NOT NULL,          -- relative to the queue directory

    rcpt_total              INTEGER NOT NULL CHECK (rcpt_total > 0),
    rcpt_pending            INTEGER NOT NULL CHECK (rcpt_pending >= 0),
    attempts                INTEGER NOT NULL DEFAULT 0,
    next_attempt_at         INTEGER,                   -- non-NULL exactly when the message is schedulable
    expires_at              INTEGER NOT NULL,          -- received_at + queue TTL
    lease_owner             TEXT,                      -- worker id holding the delivery lease
    lease_until             INTEGER,
    route_id                INTEGER REFERENCES routes(id) ON DELETE SET NULL,
    last_upstream_id        INTEGER REFERENCES upstreams(id) ON DELETE SET NULL,
    last_smtp_code          INTEGER,
    last_enhanced_code      TEXT,                      -- e.g. '4.7.1'
    last_error              TEXT,

    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    finalized_at            INTEGER,                   -- set on delivered / failed / dlq; drives spool cleanup
    CHECK ((state IN ('queued', 'deferred')) = (next_attempt_at IS NOT NULL)),
    CHECK ((state = 'delivering') = (lease_owner IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK (rcpt_pending <= rcpt_total),
    CHECK (client_id IS NOT NULL OR is_system = 1)
) STRICT;

-- Scheduler: next due work. System messages (alerts) have a dedicated lane so a
-- backlog of client mail can never delay an administrator alert.
CREATE INDEX ix_messages_due ON messages(next_attempt_at) WHERE next_attempt_at IS NOT NULL;
CREATE INDEX ix_messages_due_system ON messages(next_attempt_at)
    WHERE next_attempt_at IS NOT NULL AND is_system = 1;
CREATE INDEX ix_messages_state ON messages(state, received_at);
CREATE INDEX ix_messages_client ON messages(client_id, state);
CREATE INDEX ix_messages_lease ON messages(lease_until) WHERE state = 'delivering';
CREATE INDEX ix_messages_finalized ON messages(finalized_at) WHERE finalized_at IS NOT NULL;

-- Per-recipient status (partial delivery is normal).
CREATE TABLE message_recipients (
    id                  INTEGER PRIMARY KEY,
    message_id          TEXT    NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    address             TEXT    NOT NULL,
    domain              TEXT    NOT NULL COLLATE NOCASE,
    state               TEXT    NOT NULL DEFAULT 'pending'
                                CHECK (state IN ('pending', 'delivered', 'deferred', 'failed')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    upstream_id         INTEGER REFERENCES upstreams(id) ON DELETE SET NULL,
    last_smtp_code      INTEGER,
    last_enhanced_code  TEXT,
    last_response       TEXT,
    delivered_at        INTEGER,
    updated_at          INTEGER NOT NULL,
    UNIQUE (message_id, address)
) STRICT;

CREATE INDEX ix_recipients_pending ON message_recipients(message_id) WHERE state IN ('pending', 'deferred');

-- Attempt history shown in the Queue Inspector.
CREATE TABLE delivery_attempts (
    id                INTEGER PRIMARY KEY,
    message_id        TEXT    NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    attempt           INTEGER NOT NULL,
    started_at        INTEGER NOT NULL,
    finished_at       INTEGER,
    route_id          INTEGER,
    upstream_id       INTEGER,
    upstream_name     TEXT,
    outcome           TEXT    CHECK (outcome IN ('delivered', 'partial', 'deferred', 'failed', 'error')),
    smtp_code         INTEGER,
    enhanced_code     TEXT,
    response          TEXT,                            -- last server reply line(s), truncated to 1 KiB
    tls_version       TEXT,
    tls_cipher        TEXT,
    latency_ms        INTEGER
) STRICT;

CREATE INDEX ix_attempts_message ON delivery_attempts(message_id, attempt);

------------------------------------------------------------------------------
-- Delivery log (append-mostly telemetry, pruned by retention policy)
------------------------------------------------------------------------------

-- Denormalized on purpose: rows stay readable after clients/upstreams change.
CREATE TABLE delivery_log (
    id               INTEGER PRIMARY KEY,
    ts               INTEGER NOT NULL,
    event            TEXT    NOT NULL CHECK (event IN (
                         'accepted', 'rejected', 'delivered', 'deferred', 'failed', 'expired',
                         'sandboxed', 'quarantined', 'released', 'suppressed', 'purged')),
    message_id       TEXT,                             -- NULL for SMTP-time rejections
    client_id        INTEGER,
    client_name      TEXT,
    remote_ip        TEXT,
    sender           TEXT,
    original_sender  TEXT,
    recipient        TEXT,
    subject          TEXT,
    size_bytes       INTEGER,
    upstream_id      INTEGER,
    upstream_name    TEXT,
    attempt          INTEGER,
    smtp_code        INTEGER,
    enhanced_code    TEXT,
    response         TEXT,
    latency_ms       INTEGER,
    tls_version      TEXT
) STRICT;

CREATE INDEX ix_dlog_ts ON delivery_log(ts);
CREATE INDEX ix_dlog_client_ts ON delivery_log(client_id, ts);
CREATE INDEX ix_dlog_event_ts ON delivery_log(event, ts);
CREATE INDEX ix_dlog_message ON delivery_log(message_id) WHERE message_id IS NOT NULL;
CREATE INDEX ix_dlog_recipient ON delivery_log(recipient COLLATE NOCASE);
CREATE INDEX ix_dlog_upstream_ts ON delivery_log(upstream_id, ts) WHERE upstream_id IS NOT NULL;

-- Substring search over addresses, subjects, ids and responses (trigram FTS5).
CREATE VIRTUAL TABLE delivery_log_fts USING fts5(
    sender, recipient, subject, message_id, response,
    content = 'delivery_log', content_rowid = 'id',
    tokenize = 'trigram'
);

CREATE TRIGGER delivery_log_fts_ai AFTER INSERT ON delivery_log BEGIN
    INSERT INTO delivery_log_fts (rowid, sender, recipient, subject, message_id, response)
    VALUES (new.id, new.sender, new.recipient, new.subject, new.message_id, new.response);
END;

CREATE TRIGGER delivery_log_fts_ad AFTER DELETE ON delivery_log BEGIN
    INSERT INTO delivery_log_fts (delivery_log_fts, rowid, sender, recipient, subject, message_id, response)
    VALUES ('delete', old.id, old.sender, old.recipient, old.subject, old.message_id, old.response);
END;

-- Delivery log rows are immutable; only retention pruning deletes them.
CREATE TRIGGER delivery_log_no_update BEFORE UPDATE ON delivery_log BEGIN
    SELECT RAISE(ABORT, 'delivery_log rows are immutable');
END;

------------------------------------------------------------------------------
-- Protection engine
------------------------------------------------------------------------------

CREATE TABLE circuit_breakers (
    client_id      INTEGER PRIMARY KEY REFERENCES relay_clients(id) ON DELETE CASCADE,
    state          TEXT    NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'open', 'half_open')),
    reason         TEXT    CHECK (reason IS NULL OR reason IN (
                       'rate_limit', 'duplicate_storm', 'upstream_rejections', 'manual')),
    opened_by      TEXT    CHECK (opened_by IS NULL OR opened_by IN ('auto', 'admin')),
    opened_at      INTEGER,
    reopen_at      INTEGER,                            -- when 'open' transitions to 'half_open'
    half_open_at   INTEGER,
    closed_at      INTEGER,
    trip_count     INTEGER NOT NULL DEFAULT 0,
    last_alert_at  INTEGER,
    updated_at     INTEGER NOT NULL
) STRICT;

CREATE INDEX ix_breakers_active ON circuit_breakers(state) WHERE state <> 'closed';

-- Notable protection decisions (aggregated per window; not one row per message).
CREATE TABLE protection_events (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    client_id   INTEGER REFERENCES relay_clients(id) ON DELETE SET NULL,
    kind        TEXT    NOT NULL CHECK (kind IN (
                    'rate_limited', 'duplicate_storm', 'breaker_opened', 'breaker_half_open',
                    'breaker_closed', 'size_exceeded', 'sender_denied', 'recipient_denied',
                    'loop_detected', 'auth_failed', 'plaintext_session', 'disk_guard')),
    count       INTEGER NOT NULL DEFAULT 1,
    detail      TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail))
) STRICT;

CREATE INDEX ix_protection_events_ts ON protection_events(ts);
CREATE INDEX ix_protection_events_client ON protection_events(client_id, ts);

------------------------------------------------------------------------------
-- Alerting
------------------------------------------------------------------------------

CREATE TABLE alert_channels (
    id                    INTEGER PRIMARY KEY,
    name                  TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    kind                  TEXT    NOT NULL CHECK (kind IN ('email', 'webhook_json', 'webhook_slack', 'webhook_teams')),
    email_recipients      TEXT    CHECK (email_recipients IS NULL OR json_valid(email_recipients)),
    url_secret_id         TEXT    REFERENCES secrets(id) ON DELETE SET NULL,   -- webhook URLs carry tokens: stored encrypted
    url_display           TEXT,                                               -- scheme://host/… for display only
    signing_secret_id     TEXT    REFERENCES secrets(id) ON DELETE SET NULL,   -- HMAC key for webhook_json
    email_upstream_id     INTEGER REFERENCES upstreams(id) ON DELETE SET NULL, -- bypass channel: dedicated upstream
    events                TEXT    NOT NULL CHECK (json_valid(events)),        -- subscribed event types
    min_interval_seconds  INTEGER NOT NULL DEFAULT 900 CHECK (min_interval_seconds >= 60),
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    CHECK ((kind = 'email') = (email_recipients IS NOT NULL)),
    CHECK (kind = 'email' OR url_secret_id IS NOT NULL)
) STRICT;

CREATE TABLE alert_deliveries (
    id           INTEGER PRIMARY KEY,
    ts           INTEGER NOT NULL,
    channel_id   INTEGER NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    event_id     TEXT    NOT NULL,
    event_type   TEXT    NOT NULL,
    status       TEXT    NOT NULL CHECK (status IN ('sent', 'failed', 'rate_limited')),
    http_status  INTEGER,
    error        TEXT
) STRICT;

CREATE INDEX ix_alert_deliveries_channel ON alert_deliveries(channel_id, ts);

------------------------------------------------------------------------------
-- TLS certificates managed through the UI, and the ACME cache
------------------------------------------------------------------------------

-- Certificates referenced by file path in rhenium.yaml are not stored here.
-- 'self-signed' is generated on first start so the web UI is HTTPS from the
-- beginning; uploaded or ACME certificates take precedence once bound.
CREATE TABLE tls_certificates (
    id                  INTEGER PRIMARY KEY,
    name                TEXT    NOT NULL UNIQUE,
    source              TEXT    NOT NULL CHECK (source IN ('upload', 'acme', 'self-signed')),
    subject             TEXT    NOT NULL,
    sans                TEXT    NOT NULL CHECK (json_valid(sans)),
    issuer              TEXT    NOT NULL,
    not_before          INTEGER NOT NULL,
    not_after           INTEGER NOT NULL,
    fingerprint_sha256  TEXT    NOT NULL UNIQUE,
    chain_pem           TEXT    NOT NULL,
    key_secret_id       TEXT    NOT NULL REFERENCES secrets(id) ON DELETE RESTRICT,
    bind_web            INTEGER NOT NULL DEFAULT 0 CHECK (bind_web IN (0, 1)),
    bind_smtp           INTEGER NOT NULL DEFAULT 0 CHECK (bind_smtp IN (0, 1)),
    created_at          INTEGER NOT NULL
) STRICT;

------------------------------------------------------------------------------
-- Audit log (append-only, keyed hash chain)
------------------------------------------------------------------------------

-- mac = HMAC-SHA256(audit key, prev_mac || canonical JSON of the row without mac).
-- The audit key is a random 256-bit data key sealed in `secrets` under the
-- master key, so a party holding only the database cannot forge or silently
-- re-chain entries. The chain head is
-- written to journald hourly as an external anchor against tail truncation.
CREATE TABLE audit_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           INTEGER NOT NULL,
    actor_type   TEXT    NOT NULL CHECK (actor_type IN ('user', 'token', 'system')),
    actor_id     INTEGER,
    actor_name   TEXT    NOT NULL,
    remote_ip    TEXT,
    action       TEXT    NOT NULL,                     -- e.g. 'client.credentials.rotate'
    target_type  TEXT,
    target_id    TEXT,
    outcome      TEXT    NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    detail       TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),  -- field diff, secrets redacted
    prev_mac     BLOB    NOT NULL CHECK (length(prev_mac) = 32),
    mac          BLOB    NOT NULL CHECK (length(mac) = 32)
) STRICT;

CREATE INDEX ix_audit_ts ON audit_log(ts);
CREATE INDEX ix_audit_actor ON audit_log(actor_type, actor_id, ts);
CREATE INDEX ix_audit_action ON audit_log(action, ts);

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

------------------------------------------------------------------------------
-- Dashboard rollups and update awareness
------------------------------------------------------------------------------

-- Per-client counters flushed once a minute by the telemetry aggregator.
-- stats_minute is kept 48 h; stats_hour 90 days. Prometheus is the long-term store.
CREATE TABLE stats_minute (
    bucket      INTEGER NOT NULL,                      -- Unix minute (epoch seconds / 60)
    client_id   INTEGER NOT NULL,
    accepted    INTEGER NOT NULL DEFAULT 0,
    delivered   INTEGER NOT NULL DEFAULT 0,
    deferred    INTEGER NOT NULL DEFAULT 0,
    failed      INTEGER NOT NULL DEFAULT 0,
    rejected    INTEGER NOT NULL DEFAULT 0,
    suppressed  INTEGER NOT NULL DEFAULT 0,
    bytes_in    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, client_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE stats_hour (
    bucket      INTEGER NOT NULL,                      -- Unix hour
    client_id   INTEGER NOT NULL,
    accepted    INTEGER NOT NULL DEFAULT 0,
    delivered   INTEGER NOT NULL DEFAULT 0,
    deferred    INTEGER NOT NULL DEFAULT 0,
    failed      INTEGER NOT NULL DEFAULT 0,
    rejected    INTEGER NOT NULL DEFAULT 0,
    suppressed  INTEGER NOT NULL DEFAULT 0,
    bytes_in    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, client_id)
) STRICT, WITHOUT ROWID;

-- Global queue gauges sampled once a minute (48 h retention).
CREATE TABLE queue_samples (
    bucket          INTEGER PRIMARY KEY,               -- Unix minute
    queued          INTEGER NOT NULL,
    delivering      INTEGER NOT NULL,
    deferred        INTEGER NOT NULL,
    quarantined     INTEGER NOT NULL,
    dlq             INTEGER NOT NULL,
    oldest_age_s    INTEGER NOT NULL,
    spool_bytes     INTEGER NOT NULL
) STRICT;

-- Singleton: last result of the GitHub Releases check.
CREATE TABLE update_status (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    checked_at      INTEGER,
    current_version TEXT    NOT NULL,
    latest_version  TEXT,
    release_url     TEXT,
    published_at    INTEGER,
    etag            TEXT,
    last_error      TEXT
) STRICT;
