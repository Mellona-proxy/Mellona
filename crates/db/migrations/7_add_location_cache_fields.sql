-- Location 规则添加路径级缓存覆盖字段
-- None 表示继承 SNI 级缓存策略，有值则覆盖

ALTER TABLE location_rules ADD COLUMN cache_enabled INTEGER;       -- NULL=继承SNI级, 1=启用, 0=禁用
ALTER TABLE location_rules ADD COLUMN cache_ttl_seconds INTEGER;   -- NULL=继承SNI级, 有值则覆盖TTL
