-- 初始完整 schema：所有表的建表语句和索引
-- 使用 CREATE TABLE IF NOT EXISTS 保证幂等，兼容旧版数据库

-- ============================================================
-- 核心表
-- ============================================================

CREATE TABLE IF NOT EXISTS routes (
    domain                       TEXT PRIMARY KEY,
    upstream                     TEXT NOT NULL,
    ssl_enabled                  INTEGER NOT NULL DEFAULT 0,
    force_https                  INTEGER NOT NULL DEFAULT 0,
    hsts                         INTEGER NOT NULL DEFAULT 0,
    hsts_subdomains              INTEGER NOT NULL DEFAULT 0,
    hsts_preload                 INTEGER NOT NULL DEFAULT 0,
    cache_assets                 INTEGER NOT NULL DEFAULT 0,
    min_http_version             TEXT NOT NULL DEFAULT '1.0',
    cert_path                    TEXT,
    key_path                     TEXT,
    enabled                      INTEGER NOT NULL DEFAULT 1,
    created_at                   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at                   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    route_type                   TEXT NOT NULL DEFAULT 'proxy',
    forward_scheme               TEXT,
    forward_domain               TEXT,
    redirect_status_code         INTEGER NOT NULL DEFAULT 301,
    preserve_path                INTEGER NOT NULL DEFAULT 1,
    custom_content               TEXT,
    custom_headers               TEXT,
    url_rewrite_pattern          TEXT,
    url_rewrite_replacement      TEXT,
    conditional_header_name      TEXT,
    conditional_header_value     TEXT,
    custom_content_type          TEXT NOT NULL DEFAULT 'inline',
    ssl_verify                   INTEGER NOT NULL DEFAULT 1,
    enable_x_content_type_options INTEGER NOT NULL DEFAULT 1,
    enable_x_frame_options       INTEGER NOT NULL DEFAULT 1,
    enable_referrer_policy       INTEGER NOT NULL DEFAULT 1,
    lb_policy                    TEXT NOT NULL DEFAULT 'random',
    lb_weights                   TEXT NOT NULL DEFAULT '',
    health_webhook_url           TEXT,
    cache_ttl_seconds            INTEGER NOT NULL DEFAULT 0,
    cache_path_prefixes          TEXT NOT NULL DEFAULT '[]',
    ssl_cert_id                  INTEGER,
    circuit_breaker_enabled      INTEGER NOT NULL DEFAULT 1,
    cb_window_secs               INTEGER NOT NULL DEFAULT 30,
    cb_failure_percent           INTEGER NOT NULL DEFAULT 50,
    cb_min_requests              INTEGER NOT NULL DEFAULT 5,
    cb_recovery_secs             INTEGER NOT NULL DEFAULT 30,
    slow_start_secs              INTEGER NOT NULL DEFAULT 30,
    slow_start_start_percent     INTEGER NOT NULL DEFAULT 10,
    slow_start_failure_percent   INTEGER NOT NULL DEFAULT 50,
    slow_start_min_probes        INTEGER NOT NULL DEFAULT 3,
    upstream_timeout_secs        INTEGER NOT NULL DEFAULT 0,
    multi_backend                INTEGER NOT NULL DEFAULT 0,
    grpc_enabled                 INTEGER NOT NULL DEFAULT 0,
    canary_enabled               INTEGER NOT NULL DEFAULT 0,
    canary_target_index          INTEGER NOT NULL DEFAULT 0,
    canary_start_percent         INTEGER NOT NULL DEFAULT 5,
    canary_end_percent           INTEGER NOT NULL DEFAULT 100,
    canary_duration_secs         INTEGER NOT NULL DEFAULT 600,
    canary_status                TEXT NOT NULL DEFAULT 'idle',
    canary_error_threshold_percent INTEGER NOT NULL DEFAULT 5,
    canary_min_requests          INTEGER NOT NULL DEFAULT 3,
    source                       TEXT NOT NULL DEFAULT 'manual',
    docker_container_id          TEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS certs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    domain           TEXT NOT NULL,
    cert_path        TEXT NOT NULL,
    key_path         TEXT NOT NULL,
    expires_at       TEXT,
    issuer           TEXT,
    fingerprint      TEXT,
    auto_renew       INTEGER NOT NULL DEFAULT 1,
    renew_before_days INTEGER NOT NULL DEFAULT 0,
    challenge_type   TEXT NOT NULL DEFAULT 'http-01',
    dns_provider_id  INTEGER DEFAULT NULL,
    revoked          INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    UNIQUE(domain)
);

CREATE TABLE IF NOT EXISTS streams (
    name        TEXT PRIMARY KEY,
    listen_port INTEGER NOT NULL UNIQUE,
    target_addr TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    protocol    TEXT NOT NULL DEFAULT 'tcp',
    tls_enabled INTEGER NOT NULL DEFAULT 0,
    tls_mode    TEXT NOT NULL DEFAULT 'termination',
    cert_path   TEXT,
    key_path    TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_streams_listen_port ON streams(listen_port);

-- ============================================================
-- 审计 & 设置
-- ============================================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jwt_secret (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    secret  TEXT NOT NULL
);

-- ============================================================
-- ACME 证书
-- ============================================================

CREATE TABLE IF NOT EXISTS acme_accounts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT NOT NULL,
    ca_url      TEXT NOT NULL,
    credentials TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    UNIQUE(email, ca_url)
);

-- ============================================================
-- 指标
-- ============================================================

CREATE TABLE IF NOT EXISTS metrics_hourly (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket      TEXT NOT NULL UNIQUE,
    status_2xx  INTEGER NOT NULL DEFAULT 0,
    status_4xx  INTEGER NOT NULL DEFAULT 0,
    status_5xx  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_metrics_hourly_bucket ON metrics_hourly(bucket);

-- ============================================================
-- 访问控制
-- ============================================================

CREATE TABLE IF NOT EXISTS access_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL DEFAULT '',
    rule_type   TEXT NOT NULL DEFAULT 'whitelist',
    source      TEXT NOT NULL DEFAULT 'manual',
    cidr        TEXT NOT NULL,
    description TEXT,
    country_code TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_access_rules_rule_type ON access_rules(rule_type);

CREATE TABLE IF NOT EXISTS basic_auth_rules (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL DEFAULT '',
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS rate_limit_rules (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT NOT NULL DEFAULT '',
    scope              TEXT NOT NULL DEFAULT 'ip',
    requests_per_minute INTEGER NOT NULL,
    burst              INTEGER NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 1,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS access_rule_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT,
    deny_action TEXT NOT NULL DEFAULT '403',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS access_rule_group_items (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id  INTEGER NOT NULL,
    section   TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    rule_id   INTEGER NOT NULL,
    FOREIGN KEY (group_id) REFERENCES access_rule_groups(id) ON DELETE CASCADE,
    UNIQUE(group_id, section, rule_type, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_group_items_group ON access_rule_group_items(group_id);

CREATE TABLE IF NOT EXISTS route_rule_groups (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    domain    TEXT NOT NULL,
    group_id  INTEGER NOT NULL,
    FOREIGN KEY (group_id) REFERENCES access_rule_groups(id) ON DELETE CASCADE,
    UNIQUE(domain, group_id)
);

CREATE INDEX IF NOT EXISTS idx_route_rule_groups_domain ON route_rule_groups(domain);

CREATE TABLE IF NOT EXISTS route_acl_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain      TEXT NOT NULL,
    rule_type   TEXT NOT NULL,
    rule_id     INTEGER NOT NULL,
    deny_action TEXT NOT NULL DEFAULT '444',
    UNIQUE(domain, rule_type, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_route_acl_rules_domain ON route_acl_rules(domain);

-- ============================================================
-- DNS & DDNS
-- ============================================================

CREATE TABLE IF NOT EXISTS dns_providers (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    provider    TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    credentials TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_dns_providers_provider ON dns_providers(provider);

CREATE TABLE IF NOT EXISTS ddns_tasks (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    dns_provider_id  INTEGER NOT NULL,
    domains          TEXT NOT NULL,
    record_type      TEXT NOT NULL DEFAULT 'A',
    ip_source        TEXT NOT NULL DEFAULT 'auto',
    ip_detect_url    TEXT NOT NULL DEFAULT '',
    manual_ip        TEXT NOT NULL DEFAULT '',
    ttl              INTEGER NOT NULL DEFAULT 300,
    check_interval   INTEGER NOT NULL DEFAULT 300,
    last_ip          TEXT NOT NULL DEFAULT '',
    last_check_at    TEXT NOT NULL DEFAULT '',
    last_update_at   TEXT NOT NULL DEFAULT '',
    last_result      TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    FOREIGN KEY (dns_provider_id) REFERENCES dns_providers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ddns_tasks_provider ON ddns_tasks(dns_provider_id);
CREATE INDEX IF NOT EXISTS idx_ddns_tasks_enabled ON ddns_tasks(enabled);

CREATE TABLE IF NOT EXISTS pending_dns_challenges (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    domain           TEXT NOT NULL,
    dns_value        TEXT NOT NULL,
    dns_provider_id  INTEGER NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    FOREIGN KEY (dns_provider_id) REFERENCES dns_providers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pending_dns_challenges_domain ON pending_dns_challenges(domain);

-- ============================================================
-- 通知系统
-- ============================================================

CREATE TABLE IF NOT EXISTS notification_channels (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    channel_type  TEXT NOT NULL,
    config        TEXT NOT NULL DEFAULT '{}',
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS notification_rules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type     TEXT NOT NULL,
    channel_id     INTEGER NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 1,
    debounce_secs  INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    FOREIGN KEY (channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE,
    UNIQUE(event_type, channel_id)
);

CREATE INDEX IF NOT EXISTS idx_notification_rules_event ON notification_rules(event_type);

CREATE TABLE IF NOT EXISTS notification_debounce (
    event_type  TEXT NOT NULL,
    channel_id  INTEGER NOT NULL,
    last_sent   TEXT NOT NULL,
    PRIMARY KEY (event_type, channel_id)
);

CREATE TABLE IF NOT EXISTS notification_queue (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type       TEXT NOT NULL,
    target           TEXT NOT NULL DEFAULT '',
    detail           TEXT,
    idempotency_key  TEXT NOT NULL DEFAULT '' UNIQUE,
    status           TEXT NOT NULL DEFAULT 'pending',
    attempt_count    INTEGER NOT NULL DEFAULT 0,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    next_attempt_at  TEXT,
    last_error       TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    delivered_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_nq_status ON notification_queue(status);
CREATE INDEX IF NOT EXISTS idx_nq_idempotency ON notification_queue(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_nq_next_attempt ON notification_queue(next_attempt_at);
