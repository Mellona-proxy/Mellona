-- 路径级高级路由（Location 规则）
-- 挂在 routes 域名下，SNI 匹配后按路径匹配 Location 规则
-- 支持 redirect（301/302）、proxy（转发到不同上游）、rewrite（URL 重写）

CREATE TABLE IF NOT EXISTS location_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT NOT NULL,
    path_pattern    TEXT NOT NULL,           -- 路径匹配模式：精确路径如 /.well-known/caldav，或前缀如 /api/
    match_type      TEXT NOT NULL DEFAULT 'prefix',  -- prefix（前缀匹配）或 exact（精确匹配）
    action          TEXT NOT NULL,           -- redirect / proxy / rewrite
    -- redirect 动作
    redirect_url    TEXT,                    -- 重定向目标 URL（支持 $scheme://$host 前缀变量）
    redirect_status INTEGER NOT NULL DEFAULT 301,     -- 301/302/307/308
    -- proxy 动作
    upstream        TEXT,                    -- 转发到不同的上游地址
    -- rewrite 动作
    rewrite_pattern TEXT,                    -- 正则表达式
    rewrite_replacement TEXT,                -- 替换字符串
    -- 通用
    enabled         INTEGER NOT NULL DEFAULT 1,
    priority        INTEGER NOT NULL DEFAULT 0,       -- 优先级，数值越大越先匹配
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    FOREIGN KEY (domain) REFERENCES routes(domain) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_location_rules_domain ON location_rules(domain);
CREATE INDEX IF NOT EXISTS idx_location_rules_domain_priority ON location_rules(domain, priority DESC);
