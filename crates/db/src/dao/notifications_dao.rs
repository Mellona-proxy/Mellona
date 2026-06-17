use mellona_core::CoreError;
use mellona_core::types::{NotificationChannel, NotificationChannelType, NotificationRule};
use sqlx::SqlitePool;

// ==================== 渠道 CRUD ====================

pub async fn list_channels(pool: &SqlitePool) -> Result<Vec<NotificationChannel>, CoreError> {
    let rows = sqlx::query_as::<_, ChannelRow>(
        "SELECT id, name, channel_type, config, enabled, created_at, updated_at FROM notification_channels ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into()).collect())
}

pub async fn get_channel(pool: &SqlitePool, id: i64) -> Result<NotificationChannel, CoreError> {
    let row = sqlx::query_as::<_, ChannelRow>(
        "SELECT id, name, channel_type, config, enabled, created_at, updated_at FROM notification_channels WHERE id = ?1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.into())
}

pub async fn create_channel(
    pool: &SqlitePool,
    name: &str,
    channel_type: &NotificationChannelType,
    config: &str,
    enabled: bool,
) -> Result<i64, CoreError> {
    let type_str = match channel_type {
        NotificationChannelType::Email => "email",
        NotificationChannelType::Webhook => "webhook",
    };

    let result = sqlx::query(
        "INSERT INTO notification_channels (name, channel_type, config, enabled) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(name)
    .bind(type_str)
    .bind(config)
    .bind(enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update_channel(
    pool: &SqlitePool,
    id: i64,
    name: &str,
    channel_type: &NotificationChannelType,
    config: &str,
    enabled: bool,
) -> Result<(), CoreError> {
    let type_str = match channel_type {
        NotificationChannelType::Email => "email",
        NotificationChannelType::Webhook => "webhook",
    };

    sqlx::query(
        "UPDATE notification_channels SET name = ?1, channel_type = ?2, config = ?3, enabled = ?4, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?5",
    )
    .bind(name)
    .bind(type_str)
    .bind(config)
    .bind(enabled as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn update_channel_config(
    pool: &SqlitePool,
    id: i64,
    config: &str,
) -> Result<(), CoreError> {
    sqlx::query(
        "UPDATE notification_channels SET config = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?2",
    )
    .bind(config)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn delete_channel(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM notification_channels WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

// ==================== 规则 CRUD ====================

pub async fn list_rules(pool: &SqlitePool) -> Result<Vec<NotificationRule>, CoreError> {
    let rows = sqlx::query_as::<_, RuleRow>(
        "SELECT id, name, event_type, channel_id, enabled, debounce_secs, created_at FROM notification_rules ORDER BY name, event_type, channel_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into()).collect())
}

pub async fn get_rule(pool: &SqlitePool, id: i64) -> Result<Option<NotificationRule>, CoreError> {
    let row = sqlx::query_as::<_, RuleRow>(
        "SELECT id, name, event_type, channel_id, enabled, debounce_secs, created_at FROM notification_rules WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(|r| r.into()))
}

pub async fn list_rules_by_event(
    pool: &SqlitePool,
    event_type: &str,
) -> Result<Vec<NotificationRule>, CoreError> {
    let rows = sqlx::query_as::<_, RuleRow>(
        "SELECT id, name, event_type, channel_id, enabled, debounce_secs, created_at FROM notification_rules WHERE event_type = ?1",
    )
    .bind(event_type)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into()).collect())
}

/// 获取某事件的所有已启用规则（含渠道信息，用于通知发送）
pub async fn list_enabled_rules_with_channel(
    pool: &SqlitePool,
    event_type: &str,
) -> Result<Vec<(NotificationRule, NotificationChannel)>, CoreError> {
    let rows = sqlx::query_as::<_, RuleWithChannelRow>(
        "SELECT r.id, r.name, r.event_type, r.channel_id, r.enabled, r.debounce_secs, r.created_at,
                c.id as c_id, c.name as c_name, c.channel_type as c_channel_type, c.config as c_config, c.enabled as c_enabled, c.created_at as c_created_at, c.updated_at as c_updated_at
         FROM notification_rules r
         JOIN notification_channels c ON r.channel_id = c.id
         WHERE r.event_type = ?1 AND r.enabled = 1 AND c.enabled = 1",
    )
    .bind(event_type)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into()).collect())
}

pub async fn create_rule(
    pool: &SqlitePool,
    name: &str,
    event_type: &str,
    channel_id: i64,
    enabled: bool,
    debounce_secs: u64,
) -> Result<i64, CoreError> {
    // UPSERT：如果 (event_type, channel_id) 已存在则更新，避免批量创建时 UNIQUE 约束报错
    let result = sqlx::query(
        "INSERT INTO notification_rules (name, event_type, channel_id, enabled, debounce_secs) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(event_type, channel_id) DO UPDATE SET name = ?1, enabled = ?4, debounce_secs = ?5",
    )
    .bind(name)
    .bind(event_type)
    .bind(channel_id)
    .bind(enabled as i64)
    .bind(debounce_secs as i64)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!(
            table = "notification_rules",
            on_conflict = "(event_type, channel_id)",
            event_type,
            channel_id,
            error = %e,
            "UPSERT 失败：ON CONFLICT 子句不匹配 UNIQUE 约束，请检查数据库 schema"
        );
        CoreError::Database(format!(
            "notification_rules UPSERT 失败 (event_type={}, channel_id={}): {}",
            event_type, channel_id, e
        ))
    })?;

    Ok(result.last_insert_rowid())
}

pub async fn update_rule(
    pool: &SqlitePool,
    id: i64,
    enabled: bool,
    debounce_secs: u64,
) -> Result<(), CoreError> {
    sqlx::query("UPDATE notification_rules SET enabled = ?1, debounce_secs = ?2 WHERE id = ?3")
        .bind(enabled as i64)
        .bind(debounce_secs as i64)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn delete_rule(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM notification_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

// ==================== Row 类型 ====================

#[derive(sqlx::FromRow)]
struct ChannelRow {
    id: i64,
    name: String,
    channel_type: String,
    config: String,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl From<ChannelRow> for NotificationChannel {
    fn from(r: ChannelRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            channel_type: match r.channel_type.as_str() {
                "email" => NotificationChannelType::Email,
                _ => NotificationChannelType::Webhook,
            },
            config: r.config,
            enabled: r.enabled != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct RuleRow {
    id: i64,
    name: String,
    event_type: String,
    channel_id: i64,
    enabled: i64,
    debounce_secs: i64,
    created_at: String,
}

impl From<RuleRow> for NotificationRule {
    fn from(r: RuleRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            event_type: r.event_type,
            channel_id: r.channel_id,
            enabled: r.enabled != 0,
            debounce_secs: r.debounce_secs as u64,
            created_at: r.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct RuleWithChannelRow {
    id: i64,
    name: String,
    event_type: String,
    channel_id: i64,
    enabled: i64,
    debounce_secs: i64,
    created_at: String,
    c_id: i64,
    c_name: String,
    c_channel_type: String,
    c_config: String,
    c_enabled: i64,
    c_created_at: String,
    c_updated_at: String,
}

impl From<RuleWithChannelRow> for (NotificationRule, NotificationChannel) {
    fn from(r: RuleWithChannelRow) -> Self {
        (
            NotificationRule {
                id: r.id,
                name: r.name,
                event_type: r.event_type,
                channel_id: r.channel_id,
                enabled: r.enabled != 0,
                debounce_secs: r.debounce_secs as u64,
                created_at: r.created_at,
            },
            NotificationChannel {
                id: r.c_id,
                name: r.c_name,
                channel_type: match r.c_channel_type.as_str() {
                    "email" => NotificationChannelType::Email,
                    _ => NotificationChannelType::Webhook,
                },
                config: r.c_config,
                enabled: r.c_enabled != 0,
                created_at: r.c_created_at,
                updated_at: r.c_updated_at,
            },
        )
    }
}

// ==================== 通知队列（持久化 + 重试） ====================

/// 通知队列条目
#[derive(Clone, Debug, serde::Serialize)]
pub struct NotificationQueueEntry {
    pub id: i64,
    pub event_type: String,
    pub target: String,
    pub detail: Option<String>,
    pub idempotency_key: String,
    pub status: String,
    pub attempt_count: i64,
    pub max_attempts: i64,
    pub next_attempt_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub delivered_at: Option<String>,
}

/// 入队：将事件写入通知队列（幂等，基于 idempotency_key 去重）
pub async fn enqueue(pool: &SqlitePool, event: &mellona_core::Event) -> Result<(), CoreError> {
    let detail = if event.detail.is_empty() {
        None
    } else {
        Some(&event.detail)
    };
    sqlx::query(
        "INSERT INTO notification_queue (event_type, target, detail, idempotency_key, status)
         VALUES (?1, ?2, ?3, ?4, 'pending')
         ON CONFLICT(idempotency_key) DO NOTHING",
    )
    .bind(&event.event_type)
    .bind(&event.target)
    .bind(detail)
    .bind(&event.idempotency_key)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!(
            table = "notification_queue",
            on_conflict = "(idempotency_key)",
            event_type = %event.event_type,
            idempotency_key = %event.idempotency_key,
            error = %e,
            "入队失败：ON CONFLICT 子句不匹配 UNIQUE 约束，请检查数据库 schema"
        );
        CoreError::Database(format!(
            "notification_queue 入队失败 (event_type={}, idempotency_key={}): {}",
            event.event_type, event.idempotency_key, e
        ))
    })?;

    Ok(())
}

/// 获取待处理的通知（pending 或 failed 且 next_attempt_at <= now）
pub async fn fetch_pending(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<NotificationQueueEntry>, CoreError> {
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let rows = sqlx::query_as::<_, NotificationQueueRow>(
        "SELECT id, event_type, target, detail, idempotency_key, status, attempt_count, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
         FROM notification_queue
         WHERE (status = 'pending' OR (status = 'failed' AND next_attempt_at <= ?1))
         ORDER BY created_at ASC
         LIMIT ?2",
    )
    .bind(&now)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into()).collect())
}

/// 标记通知发送成功
pub async fn mark_delivered(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let result = sqlx::query(
        "UPDATE notification_queue SET status = 'delivered', delivered_at = ?1 WHERE id = ?2 AND status IN ('pending', 'failed')",
    )
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        tracing::debug!(id, "mark_delivered: 记录已处理或不存在，跳过");
    }

    Ok(())
}

/// 标记通知已跳过（无匹配规则，不需要发送）
pub async fn mark_skipped(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE notification_queue SET status = 'skipped' WHERE id = ?1 AND status IN ('pending', 'failed')",
    )
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        tracing::debug!(id, "mark_skipped: 记录已处理或不存在，跳过");
    }

    Ok(())
}

/// 标记通知发送失败，计算下次重试时间（原子操作）
pub async fn mark_failed(pool: &SqlitePool, id: i64, error: &str) -> Result<(), CoreError> {
    // 原子 UPDATE：用 status 作为乐观锁条件，避免并发 SELECT+UPDATE 竞争
    // 退避延迟在 SQL 中用 attempt_count 计算：delay = min(2^attempt_count, 60) 秒
    // attempt_count 在 UPDATE 内递增，所以 WHERE 中的 attempt_count 是旧值
    // 注意：strftime 输出 ISO 8601 格式，与 fetch_pending 中 chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string() 格式一致
    let result = sqlx::query(
        "UPDATE notification_queue SET \
         attempt_count = attempt_count + 1, \
         last_error = ?1, \
         status = CASE WHEN attempt_count + 1 >= max_attempts THEN 'dead' ELSE 'failed' END, \
         next_attempt_at = CASE \
           WHEN attempt_count + 1 >= max_attempts THEN next_attempt_at \
           ELSE strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+' || min(1 << attempt_count, 60) || ' seconds') \
         END \
         WHERE id = ?2 AND status IN ('pending', 'failed')",
    )
    .bind(error)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        // 可能已被其他 worker 处理，或记录不存在/状态不对
        tracing::debug!(id, "mark_failed: 记录已处理或不存在，跳过");
    }

    Ok(())
}

/// 查询通知历史（分页）
pub async fn list_history(
    pool: &SqlitePool,
    status: Option<&str>,
    event_type: Option<&str>,
    offset: i64,
    limit: i64,
) -> Result<(Vec<NotificationQueueEntry>, i64), CoreError> {
    // 动态构建 WHERE 条件，避免 4 种组合的重复 SQL
    let mut where_clauses: Vec<String> = Vec::new();
    let mut count_sql = "SELECT COUNT(*) FROM notification_queue".to_string();
    let mut select_sql = "SELECT id, event_type, target, detail, idempotency_key, status, attempt_count, max_attempts,
                        next_attempt_at, last_error, created_at, delivered_at
                 FROM notification_queue".to_string();

    if status.is_some() {
        where_clauses.push("status = ?".to_string());
    }
    if event_type.is_some() {
        where_clauses.push("event_type = ?".to_string());
    }

    if !where_clauses.is_empty() {
        let where_str = format!(" WHERE {}", where_clauses.join(" AND "));
        count_sql.push_str(&where_str);
        select_sql.push_str(&where_str);
    }
    select_sql.push_str(" ORDER BY created_at DESC LIMIT ? OFFSET ?");

    // COUNT 查询
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(s) = status {
        count_q = count_q.bind(s);
    }
    if let Some(et) = event_type {
        count_q = count_q.bind(et);
    }
    let total = count_q
        .fetch_one(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    // SELECT 查询
    let mut select_q = sqlx::query_as::<_, NotificationQueueRow>(&select_sql);
    if let Some(s) = status {
        select_q = select_q.bind(s);
    }
    if let Some(et) = event_type {
        select_q = select_q.bind(et);
    }
    let rows = select_q
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok((rows.into_iter().map(|r| r.into()).collect(), total))
}

/// 重试死信
pub async fn retry_dead(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE notification_queue SET status = 'pending', attempt_count = 0, next_attempt_at = NULL, last_error = NULL WHERE id = ?1 AND status = 'dead'",
    )
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::Database(format!(
            "死信记录 {} 不存在或状态不是 dead",
            id
        )));
    }

    Ok(())
}

/// 删除死信
pub async fn delete_dead(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM notification_queue WHERE id = ?1 AND status = 'dead'")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::Database(format!(
            "死信记录 {} 不存在或状态不是 dead",
            id
        )));
    }

    Ok(())
}

/// 清理已投递/已跳过的通知（超过 30 天）
pub async fn cleanup_delivered(pool: &SqlitePool) -> Result<u64, CoreError> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(30))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let result = sqlx::query(
        "DELETE FROM notification_queue WHERE status IN ('delivered', 'skipped') AND created_at < ?1",
    )
    .bind(&cutoff)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.rows_affected())
}

#[derive(sqlx::FromRow)]
struct NotificationQueueRow {
    id: i64,
    event_type: String,
    target: String,
    detail: Option<String>,
    idempotency_key: String,
    status: String,
    attempt_count: i64,
    max_attempts: i64,
    next_attempt_at: Option<String>,
    last_error: Option<String>,
    created_at: String,
    delivered_at: Option<String>,
}

impl From<NotificationQueueRow> for NotificationQueueEntry {
    fn from(r: NotificationQueueRow) -> Self {
        Self {
            id: r.id,
            event_type: r.event_type,
            target: r.target,
            detail: r.detail,
            idempotency_key: r.idempotency_key,
            status: r.status,
            attempt_count: r.attempt_count,
            max_attempts: r.max_attempts,
            next_attempt_at: r.next_attempt_at,
            last_error: r.last_error,
            created_at: r.created_at,
            delivered_at: r.delivered_at,
        }
    }
}
