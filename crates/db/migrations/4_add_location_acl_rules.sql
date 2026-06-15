-- 路径级 Location 规则的 ACL 覆盖
-- 当 Location 规则有自己的 ACL 时，忽略 SNI 级 ACL，使用 Location 级 ACL
-- HTTPS/HSTS/min_http_version 等设置始终沿用 SNI 级

CREATE TABLE IF NOT EXISTS location_acl_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    location_rule_id INTEGER NOT NULL,
    rule_type       TEXT NOT NULL,           -- ip_access / basic_auth / rate_limit
    rule_id         INTEGER NOT NULL,        -- 对应 access_rules / basic_auth_rules / rate_limit_rules 的 id
    deny_action     TEXT NOT NULL DEFAULT '444',
    UNIQUE(location_rule_id, rule_type, rule_id),
    FOREIGN KEY (location_rule_id) REFERENCES location_rules(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_location_acl_rules_location ON location_acl_rules(location_rule_id);
