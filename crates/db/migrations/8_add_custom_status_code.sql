-- 自定义页面 HTTP 状态码（0 = 自动从 URL 路径推断，兼容旧数据）
ALTER TABLE routes ADD COLUMN custom_status_code INTEGER NOT NULL DEFAULT 0;
