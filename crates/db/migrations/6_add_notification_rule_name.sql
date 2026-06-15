-- 6: 为通知规则添加 name 字段
ALTER TABLE notification_rules ADD COLUMN name TEXT NOT NULL DEFAULT '';
