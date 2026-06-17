use mellona_core::CoreError;
use mellona_core::rate_limit::RateLimitRule;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct RateLimitRuleRow {
    id: i64,
    name: String,
    scope: String,
    requests_per_minute: i64,
    burst: i64,
    enabled: i64,
}

impl From<RateLimitRuleRow> for RateLimitRule {
    fn from(r: RateLimitRuleRow) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            scope: r.scope,
            requests_per_minute: r.requests_per_minute as u32,
            burst: r.burst as u32,
            enabled: r.enabled != 0,
        }
    }
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<RateLimitRule>, CoreError> {
    let rows = sqlx::query_as::<_, RateLimitRuleRow>(
        "SELECT id, name, scope, requests_per_minute, burst, enabled FROM rate_limit_rules ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RateLimitRule::from).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<RateLimitRule, CoreError> {
    let row = sqlx::query_as::<_, RateLimitRuleRow>(
        "SELECT id, name, scope, requests_per_minute, burst, enabled FROM rate_limit_rules WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?
    .ok_or_else(|| CoreError::NotFound(format!("速率限制规则不存在: {}", id)))?;

    Ok(RateLimitRule::from(row))
}

pub async fn insert(pool: &SqlitePool, rule: &RateLimitRule) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO rate_limit_rules (name, scope, requests_per_minute, burst, enabled) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&rule.name)
    .bind(&rule.scope)
    .bind(rule.requests_per_minute as i64)
    .bind(rule.burst as i64)
    .bind(rule.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, rule: &RateLimitRule) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE rate_limit_rules SET name=?1, scope=?2, requests_per_minute=?3, burst=?4, enabled=?5, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?6",
    )
    .bind(&rule.name)
    .bind(&rule.scope)
    .bind(rule.requests_per_minute as i64)
    .bind(rule.burst as i64)
    .bind(rule.enabled as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("速率限制规则不存在: {}", id)));
    }
    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM rate_limit_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("速率限制规则不存在: {}", id)));
    }
    Ok(())
}
