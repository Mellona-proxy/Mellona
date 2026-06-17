use mellona_core::CoreError;
use mellona_core::types::LocationRule;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct LocationRuleRow {
    id: i64,
    domain: String,
    path_pattern: String,
    match_type: String,
    action: String,
    redirect_url: Option<String>,
    redirect_status: i64,
    upstream: Option<String>,
    rewrite_pattern: Option<String>,
    rewrite_replacement: Option<String>,
    enabled: i64,
    priority: i64,
    cache_enabled: Option<i64>,
    cache_ttl_seconds: Option<i64>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

impl From<LocationRuleRow> for LocationRule {
    fn from(r: LocationRuleRow) -> Self {
        Self {
            id: r.id,
            domain: r.domain,
            path_pattern: r.path_pattern,
            match_type: r.match_type,
            action: r.action,
            redirect_url: r.redirect_url,
            redirect_status: r.redirect_status as u16,
            upstream: r.upstream,
            rewrite_pattern: r.rewrite_pattern,
            rewrite_replacement: r.rewrite_replacement,
            enabled: r.enabled != 0,
            priority: r.priority as i32,
            acl_overrides: None,   // 由 reload_location_rules 填充
            group_overrides: None, // 由 reload_location_rules 填充
            cache_enabled: r.cache_enabled.map(|v| v != 0),
            cache_ttl_seconds: r.cache_ttl_seconds.map(|v| v as u32),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

const SELECT_COLS: &str = "SELECT id, domain, path_pattern, match_type, action, \
         redirect_url, redirect_status, upstream, rewrite_pattern, rewrite_replacement, \
         enabled, priority, cache_enabled, cache_ttl_seconds, created_at, updated_at \
         FROM location_rules";

pub async fn list_by_domain(
    pool: &SqlitePool,
    domain: &str,
) -> Result<Vec<LocationRule>, CoreError> {
    let rows = sqlx::query_as::<_, LocationRuleRow>(&format!(
        "{} WHERE domain = ?1 ORDER BY priority DESC, id ASC",
        SELECT_COLS
    ))
    .bind(domain)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(LocationRule::from).collect())
}

/// 批量加载所有 Location 规则（扁平列表）
pub async fn list_all(pool: &SqlitePool) -> Result<Vec<LocationRule>, CoreError> {
    let rows = sqlx::query_as::<_, LocationRuleRow>(&format!(
        "{} ORDER BY domain, priority DESC, id ASC",
        SELECT_COLS
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(LocationRule::from).collect())
}

/// 批量加载所有域名的 Location 规则，按域名分组返回
pub async fn list_all_grouped(
    pool: &SqlitePool,
) -> Result<std::collections::HashMap<String, Vec<LocationRule>>, CoreError> {
    let rows = sqlx::query_as::<_, LocationRuleRow>(&format!(
        "{} ORDER BY domain, priority DESC, id ASC",
        SELECT_COLS
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    let mut map: std::collections::HashMap<String, Vec<LocationRule>> =
        std::collections::HashMap::new();
    for row in rows {
        let rule = LocationRule::from(row);
        map.entry(rule.domain.clone()).or_default().push(rule);
    }
    Ok(map)
}

pub async fn insert(pool: &SqlitePool, rule: &LocationRule) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO location_rules (domain, path_pattern, match_type, action, \
         redirect_url, redirect_status, upstream, rewrite_pattern, rewrite_replacement, \
         enabled, priority, cache_enabled, cache_ttl_seconds) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&rule.domain)
    .bind(&rule.path_pattern)
    .bind(&rule.match_type)
    .bind(&rule.action)
    .bind(&rule.redirect_url)
    .bind(rule.redirect_status as i64)
    .bind(&rule.upstream)
    .bind(&rule.rewrite_pattern)
    .bind(&rule.rewrite_replacement)
    .bind(rule.enabled as i64)
    .bind(rule.priority as i64)
    .bind(rule.cache_enabled.map(|v| v as i64))
    .bind(rule.cache_ttl_seconds.map(|v| v as i64))
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(format!("插入 Location 规则失败: {}", e)))?;

    Ok(result.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, rule: &LocationRule) -> Result<(), CoreError> {
    sqlx::query(
        "UPDATE location_rules SET path_pattern = ?1, match_type = ?2, action = ?3, \
         redirect_url = ?4, redirect_status = ?5, upstream = ?6, \
         rewrite_pattern = ?7, rewrite_replacement = ?8, \
         enabled = ?9, priority = ?10, \
         cache_enabled = ?11, cache_ttl_seconds = ?12, \
         updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') \
         WHERE id = ?13",
    )
    .bind(&rule.path_pattern)
    .bind(&rule.match_type)
    .bind(&rule.action)
    .bind(&rule.redirect_url)
    .bind(rule.redirect_status as i64)
    .bind(&rule.upstream)
    .bind(&rule.rewrite_pattern)
    .bind(&rule.rewrite_replacement)
    .bind(rule.enabled as i64)
    .bind(rule.priority as i64)
    .bind(rule.cache_enabled.map(|v| v as i64))
    .bind(rule.cache_ttl_seconds.map(|v| v as i64))
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(format!("更新 Location 规则失败: {}", e)))?;

    Ok(())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<Option<LocationRule>, CoreError> {
    let row = sqlx::query_as::<_, LocationRuleRow>(&format!("{} WHERE id = ?1", SELECT_COLS))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(LocationRule::from))
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(format!("删除 Location 规则失败: {}", e)))?;
    Ok(())
}

pub async fn delete_by_domain(pool: &SqlitePool, domain: &str) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_rules WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| {
            CoreError::Database(format!("删除域名 {} 的 Location 规则失败: {}", domain, e))
        })?;
    Ok(())
}
