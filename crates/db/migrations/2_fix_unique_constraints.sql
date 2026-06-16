-- 修复旧版本数据库缺少 UNIQUE 约束的问题
-- CREATE TABLE IF NOT EXISTS 不会修改已存在的表，需要通过重建表添加约束
-- 此迁移对全新数据库是安全的（表为空，重建开销可忽略）
-- 对旧数据库会去重后重建，保留每组 UNIQUE 列中 id 最大的行

-- ============================================================
-- 1. notification_rules: 确保 UNIQUE(event_type, channel_id) 存在
-- ============================================================
CREATE TABLE notification_rules_new (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type     TEXT NOT NULL,
    channel_id     INTEGER NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 1,
    debounce_secs  INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    FOREIGN KEY (channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE,
    UNIQUE(event_type, channel_id)
);

INSERT OR IGNORE INTO notification_rules_new
    SELECT * FROM notification_rules
    WHERE id IN (SELECT MAX(id) FROM notification_rules GROUP BY event_type, channel_id);

DROP TABLE notification_rules;
ALTER TABLE notification_rules_new RENAME TO notification_rules;
CREATE INDEX IF NOT EXISTS idx_notification_rules_event ON notification_rules(event_type);

-- ============================================================
-- 2. notification_queue: 确保 idempotency_key UNIQUE 约束存在
-- ============================================================
CREATE TABLE notification_queue_new (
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

INSERT OR IGNORE INTO notification_queue_new
    SELECT * FROM notification_queue
    WHERE id IN (SELECT MAX(id) FROM notification_queue GROUP BY idempotency_key);

DROP TABLE notification_queue;
ALTER TABLE notification_queue_new RENAME TO notification_queue;
CREATE INDEX IF NOT EXISTS idx_nq_status ON notification_queue(status);
CREATE INDEX IF NOT EXISTS idx_nq_idempotency ON notification_queue(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_nq_next_attempt ON notification_queue(next_attempt_at);

-- ============================================================
-- 3. acme_accounts: 确保 UNIQUE(email, ca_url) 存在
-- ============================================================
CREATE TABLE acme_accounts_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT NOT NULL,
    ca_url      TEXT NOT NULL,
    credentials TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    UNIQUE(email, ca_url)
);

INSERT OR IGNORE INTO acme_accounts_new
    SELECT * FROM acme_accounts
    WHERE id IN (SELECT MAX(id) FROM acme_accounts GROUP BY email, ca_url);

DROP TABLE acme_accounts;
ALTER TABLE acme_accounts_new RENAME TO acme_accounts;

-- ============================================================
-- 4. metrics_hourly: 确保 bucket UNIQUE 约束存在
-- ============================================================
CREATE TABLE metrics_hourly_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket      TEXT NOT NULL UNIQUE,
    status_2xx  INTEGER NOT NULL DEFAULT 0,
    status_4xx  INTEGER NOT NULL DEFAULT 0,
    status_5xx  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

INSERT OR IGNORE INTO metrics_hourly_new
    SELECT * FROM metrics_hourly
    WHERE id IN (SELECT MAX(id) FROM metrics_hourly GROUP BY bucket);

DROP TABLE metrics_hourly;
ALTER TABLE metrics_hourly_new RENAME TO metrics_hourly;
CREATE INDEX IF NOT EXISTS idx_metrics_hourly_bucket ON metrics_hourly(bucket);
