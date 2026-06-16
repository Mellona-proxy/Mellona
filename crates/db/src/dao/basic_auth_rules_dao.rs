use mellona_core::CoreError;
use mellona_core::basic_auth::BasicAuthRule;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct BasicAuthRuleRow {
    id: i64,
    name: String,
    username: String,
    password_hash: String,
    enabled: i64,
}

impl From<BasicAuthRuleRow> for BasicAuthRule {
    fn from(r: BasicAuthRuleRow) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            username: r.username,
            password_hash: r.password_hash,
            enabled: r.enabled != 0,
        }
    }
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<BasicAuthRule>, CoreError> {
    let rows = sqlx::query_as::<_, BasicAuthRuleRow>(
        "SELECT id, name, username, password_hash, enabled FROM basic_auth_rules ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(BasicAuthRule::from).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<BasicAuthRule, CoreError> {
    let row = sqlx::query_as::<_, BasicAuthRuleRow>(
        "SELECT id, name, username, password_hash, enabled FROM basic_auth_rules WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?
    .ok_or_else(|| CoreError::NotFound(format!("Basic Auth 规则不存在: {}", id)))?;

    Ok(BasicAuthRule::from(row))
}

pub async fn insert(pool: &SqlitePool, rule: &BasicAuthRule) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO basic_auth_rules (name, username, password_hash, enabled) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&rule.name)
    .bind(&rule.username)
    .bind(&rule.password_hash)
    .bind(rule.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, rule: &BasicAuthRule) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE basic_auth_rules SET name=?1, username=?2, password_hash=?3, enabled=?4, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?5",
    )
    .bind(&rule.name)
    .bind(&rule.username)
    .bind(&rule.password_hash)
    .bind(rule.enabled as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!(
            "Basic Auth 规则不存在: {}",
            id
        )));
    }
    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM basic_auth_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!(
            "Basic Auth 规则不存在: {}",
            id
        )));
    }
    Ok(())
}
