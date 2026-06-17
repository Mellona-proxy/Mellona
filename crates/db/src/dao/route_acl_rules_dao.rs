use mellona_core::CoreError;
use mellona_core::rule_group::RouteAclRule;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct RouteAclRuleRow {
    id: i64,
    domain: String,
    rule_type: String,
    rule_id: i64,
    deny_action: String,
}

impl From<RouteAclRuleRow> for RouteAclRule {
    fn from(r: RouteAclRuleRow) -> Self {
        Self {
            id: Some(r.id),
            domain: r.domain,
            rule_type: r.rule_type,
            rule_id: r.rule_id,
            deny_action: r.deny_action,
        }
    }
}

pub async fn list_by_domain(
    pool: &SqlitePool,
    domain: &str,
) -> Result<Vec<RouteAclRule>, CoreError> {
    let rows = sqlx::query_as::<_, RouteAclRuleRow>(
        "SELECT id, domain, rule_type, rule_id, deny_action FROM route_acl_rules WHERE domain = ?1",
    )
    .bind(domain)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteAclRule::from).collect())
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<RouteAclRule>, CoreError> {
    let rows = sqlx::query_as::<_, RouteAclRuleRow>(
        "SELECT id, domain, rule_type, rule_id, deny_action FROM route_acl_rules",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteAclRule::from).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<Option<RouteAclRule>, CoreError> {
    let row = sqlx::query_as::<_, RouteAclRuleRow>(
        "SELECT id, domain, rule_type, rule_id, deny_action FROM route_acl_rules WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(RouteAclRule::from))
}

pub async fn bind(
    pool: &SqlitePool,
    domain: &str,
    rule_type: &str,
    rule_id: i64,
    deny_action: &str,
) -> Result<i64, CoreError> {
    let existing = sqlx::query_as::<_, RouteAclRuleRow>(
        "SELECT id, domain, rule_type, rule_id, deny_action FROM route_acl_rules WHERE domain = ?1 AND rule_type = ?2 AND rule_id = ?3",
    )
    .bind(domain)
    .bind(rule_type)
    .bind(rule_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if let Some(row) = existing {
        return Ok(row.id);
    }

    let result = sqlx::query(
        "INSERT INTO route_acl_rules (domain, rule_type, rule_id, deny_action) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(domain)
    .bind(rule_type)
    .bind(rule_id)
    .bind(deny_action)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn unbind(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_acl_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

pub async fn set_route_acl_rules(
    pool: &SqlitePool,
    domain: &str,
    rules: &[(String, i64, String)],
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_acl_rules WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    for (rule_type, rule_id, deny_action) in rules {
        sqlx::query(
            "INSERT INTO route_acl_rules (domain, rule_type, rule_id, deny_action) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(domain)
        .bind(rule_type)
        .bind(rule_id)
        .bind(deny_action)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    }

    Ok(())
}

pub async fn count_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<i64, CoreError> {
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM route_acl_rules WHERE rule_type = ?1 AND rule_id = ?2",
    )
    .bind(rule_type)
    .bind(rule_id)
    .fetch_one(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.0)
}

pub async fn list_domains_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT domain FROM route_acl_rules WHERE rule_type = ?1 AND rule_id = ?2")
            .bind(rule_type)
            .bind(rule_id)
            .fetch_all(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.0).collect())
}

pub async fn delete_by_domain(pool: &SqlitePool, domain: &str) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_acl_rules WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}
