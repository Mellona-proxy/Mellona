use mellona_core::CoreError;
use mellona_core::rule_group::{AccessRuleGroup, AccessRuleGroupItem, RouteRuleGroup};
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct GroupRow {
    id: i64,
    name: String,
    description: Option<String>,
    deny_action: String,
    enabled: i64,
}

impl From<GroupRow> for AccessRuleGroup {
    fn from(r: GroupRow) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            description: r.description,
            deny_action: r.deny_action,
            enabled: r.enabled != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
struct GroupItemRow {
    id: i64,
    group_id: i64,
    section: String,
    rule_type: String,
    rule_id: i64,
}

impl From<GroupItemRow> for AccessRuleGroupItem {
    fn from(r: GroupItemRow) -> Self {
        Self {
            id: Some(r.id),
            group_id: r.group_id,
            section: r.section,
            rule_type: r.rule_type,
            rule_id: r.rule_id,
        }
    }
}

#[derive(sqlx::FromRow)]
struct RouteGroupRow {
    id: i64,
    domain: String,
    group_id: i64,
}

impl From<RouteGroupRow> for RouteRuleGroup {
    fn from(r: RouteGroupRow) -> Self {
        Self {
            id: Some(r.id),
            domain: r.domain,
            group_id: r.group_id,
        }
    }
}

pub async fn list_groups(pool: &SqlitePool) -> Result<Vec<AccessRuleGroup>, CoreError> {
    let rows = sqlx::query_as::<_, GroupRow>(
        "SELECT id, name, description, deny_action, enabled FROM access_rule_groups ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(AccessRuleGroup::from).collect())
}

pub async fn get_group(pool: &SqlitePool, id: i64) -> Result<AccessRuleGroup, CoreError> {
    let row = sqlx::query_as::<_, GroupRow>(
        "SELECT id, name, description, deny_action, enabled FROM access_rule_groups WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?
    .ok_or_else(|| CoreError::NotFound(format!("规则组不存在: {}", id)))?;

    Ok(AccessRuleGroup::from(row))
}

pub async fn create_group(
    pool: &SqlitePool,
    name: &str,
    description: Option<&str>,
    deny_action: &str,
    enabled: bool,
) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO access_rule_groups (name, description, deny_action, enabled) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(name)
    .bind(description)
    .bind(deny_action)
    .bind(enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update_group(
    pool: &SqlitePool,
    id: i64,
    name: Option<&str>,
    description: Option<&str>,
    deny_action: Option<&str>,
    enabled: Option<bool>,
) -> Result<(), CoreError> {
    let existing = get_group(pool, id).await?;

    let final_name = name.unwrap_or(&existing.name);
    let final_desc = description.map(|s| s.to_string()).or(existing.description);
    let final_action = deny_action.unwrap_or(&existing.deny_action);
    let final_enabled = enabled.unwrap_or(existing.enabled);

    sqlx::query(
        "UPDATE access_rule_groups SET name=?1, description=?2, deny_action=?3, enabled=?4, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?5",
    )
    .bind(final_name)
    .bind(&final_desc)
    .bind(final_action)
    .bind(final_enabled as i64)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn delete_group(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM access_rule_groups WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("规则组不存在: {}", id)));
    }
    Ok(())
}

pub async fn list_group_items(
    pool: &SqlitePool,
    group_id: i64,
) -> Result<Vec<AccessRuleGroupItem>, CoreError> {
    let rows = sqlx::query_as::<_, GroupItemRow>(
        "SELECT id, group_id, section, rule_type, rule_id FROM access_rule_group_items WHERE group_id = ?1 ORDER BY section, rule_type, rule_id",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(AccessRuleGroupItem::from).collect())
}

pub async fn add_group_item(
    pool: &SqlitePool,
    group_id: i64,
    section: &str,
    rule_type: &str,
    rule_id: i64,
) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT OR IGNORE INTO access_rule_group_items (group_id, section, rule_type, rule_id) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(group_id)
    .bind(section)
    .bind(rule_type)
    .bind(rule_id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn remove_group_item(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM access_rule_group_items WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

pub async fn set_group_items(
    pool: &SqlitePool,
    group_id: i64,
    items: &[(String, String, i64)],
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM access_rule_group_items WHERE group_id = ?1")
        .bind(group_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    for (section, rule_type, rule_id) in items {
        sqlx::query(
            "INSERT INTO access_rule_group_items (group_id, section, rule_type, rule_id) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(group_id)
        .bind(section)
        .bind(rule_type)
        .bind(rule_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    }

    Ok(())
}

pub async fn list_route_groups(
    pool: &SqlitePool,
    domain: &str,
) -> Result<Vec<RouteRuleGroup>, CoreError> {
    let rows = sqlx::query_as::<_, RouteGroupRow>(
        "SELECT id, domain, group_id FROM route_rule_groups WHERE domain = ?1",
    )
    .bind(domain)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteRuleGroup::from).collect())
}

pub async fn bind_route_group(
    pool: &SqlitePool,
    domain: &str,
    group_id: i64,
) -> Result<i64, CoreError> {
    let result =
        sqlx::query("INSERT OR IGNORE INTO route_rule_groups (domain, group_id) VALUES (?1, ?2)")
            .bind(domain)
            .bind(group_id)
            .execute(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn unbind_route_group(
    pool: &SqlitePool,
    domain: &str,
    group_id: i64,
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_rule_groups WHERE domain = ?1 AND group_id = ?2")
        .bind(domain)
        .bind(group_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

pub async fn set_route_groups(
    pool: &SqlitePool,
    domain: &str,
    group_ids: &[i64],
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_rule_groups WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    for group_id in group_ids {
        sqlx::query("INSERT INTO route_rule_groups (domain, group_id) VALUES (?1, ?2)")
            .bind(domain)
            .bind(group_id)
            .execute(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;
    }

    Ok(())
}

pub async fn list_domains_by_group(
    pool: &SqlitePool,
    group_id: i64,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT domain FROM route_rule_groups WHERE group_id = ?1")
            .bind(group_id)
            .fetch_all(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.0).collect())
}

pub async fn list_all_route_groups(pool: &SqlitePool) -> Result<Vec<RouteRuleGroup>, CoreError> {
    let rows =
        sqlx::query_as::<_, RouteGroupRow>("SELECT id, domain, group_id FROM route_rule_groups")
            .fetch_all(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteRuleGroup::from).collect())
}

pub async fn count_group_items_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<i64, CoreError> {
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM access_rule_group_items WHERE rule_type = ?1 AND rule_id = ?2",
    )
    .bind(rule_type)
    .bind(rule_id)
    .fetch_one(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.0)
}

pub async fn list_groups_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT g.name FROM access_rule_group_items i JOIN access_rule_groups g ON i.group_id = g.id WHERE i.rule_type = ?1 AND i.rule_id = ?2",
    )
    .bind(rule_type)
    .bind(rule_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.0).collect())
}

pub async fn count_route_bindings_by_group(
    pool: &SqlitePool,
    group_id: i64,
) -> Result<i64, CoreError> {
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM route_rule_groups WHERE group_id = ?1")
        .bind(group_id)
        .fetch_one(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.0)
}

pub async fn delete_route_groups_by_domain(
    pool: &SqlitePool,
    domain: &str,
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM route_rule_groups WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}
