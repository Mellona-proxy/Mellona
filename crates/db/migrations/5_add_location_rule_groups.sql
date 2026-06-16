-- 路径级 Location 规则的规则组绑定
-- 与 SNI 级 route_rule_groups 对称，支持 Location 级绑定规则组

CREATE TABLE IF NOT EXISTS location_rule_groups (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    location_rule_id INTEGER NOT NULL,
    group_id        INTEGER NOT NULL,
    FOREIGN KEY (group_id) REFERENCES access_rule_groups(id) ON DELETE CASCADE,
    FOREIGN KEY (location_rule_id) REFERENCES location_rules(id) ON DELETE CASCADE,
    UNIQUE(location_rule_id, group_id)
);

CREATE INDEX IF NOT EXISTS idx_location_rule_groups_location ON location_rule_groups(location_rule_id);
