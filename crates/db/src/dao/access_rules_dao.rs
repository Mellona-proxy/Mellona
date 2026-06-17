use mellona_core::CoreError;
use mellona_core::acl::AccessRule;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct AccessRuleRow {
    id: i64,
    name: String,
    rule_type: String,
    source: String,
    cidr: String,
    country_code: Option<String>,
    description: Option<String>,
    enabled: i64,
}

impl From<AccessRuleRow> for AccessRule {
    fn from(r: AccessRuleRow) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            rule_type: r.rule_type,
            source: r.source,
            cidr: r.cidr,
            country_code: r.country_code,
            description: r.description,
            enabled: r.enabled != 0,
        }
    }
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<AccessRule>, CoreError> {
    let rows = sqlx::query_as::<_, AccessRuleRow>(
        "SELECT id, name, rule_type, source, cidr, country_code, description, enabled FROM access_rules ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(AccessRule::from).collect())
}

pub async fn list_by_source(pool: &SqlitePool, source: &str) -> Result<Vec<AccessRule>, CoreError> {
    let rows = sqlx::query_as::<_, AccessRuleRow>(
        "SELECT id, name, rule_type, source, cidr, country_code, description, enabled FROM access_rules WHERE source = ?1 ORDER BY id",
    )
    .bind(source)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(AccessRule::from).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<AccessRule, CoreError> {
    let row = sqlx::query_as::<_, AccessRuleRow>(
        "SELECT id, name, rule_type, source, cidr, country_code, description, enabled FROM access_rules WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?
    .ok_or_else(|| CoreError::NotFound(format!("访问规则不存在: {}", id)))?;

    Ok(AccessRule::from(row))
}

pub async fn insert(pool: &SqlitePool, rule: &AccessRule) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO access_rules (name, rule_type, source, cidr, country_code, description, enabled) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&rule.name)
    .bind(&rule.rule_type)
    .bind(&rule.source)
    .bind(&rule.cidr)
    .bind(&rule.country_code)
    .bind(&rule.description)
    .bind(rule.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, rule: &AccessRule) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE access_rules SET name=?1, rule_type=?2, source=?3, cidr=?4, country_code=?5, description=?6, enabled=?7, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?8",
    )
    .bind(&rule.name)
    .bind(&rule.rule_type)
    .bind(&rule.source)
    .bind(&rule.cidr)
    .bind(&rule.country_code)
    .bind(&rule.description)
    .bind(rule.enabled as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("访问规则不存在: {}", id)));
    }
    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM access_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("访问规则不存在: {}", id)));
    }
    Ok(())
}
