use mellona_core::CoreError;
use mellona_core::rule_group::{LocationRuleGroup, RouteAclRule};
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct LocationAclRuleRow {
    id: i64,
    location_rule_id: i64,
    rule_type: String,
    rule_id: i64,
    deny_action: String,
}

impl From<LocationAclRuleRow> for RouteAclRule {
    fn from(r: LocationAclRuleRow) -> Self {
        Self {
            id: Some(r.id),
            domain: String::new(), // location 级 ACL 不需要 domain
            rule_type: r.rule_type,
            rule_id: r.rule_id,
            deny_action: r.deny_action,
        }
    }
}

/// 查询所有 Location ACL 规则
pub async fn list_all(pool: &SqlitePool) -> Result<Vec<RouteAclRule>, CoreError> {
    let rows = sqlx::query_as::<_, LocationAclRuleRow>(
        "SELECT id, location_rule_id, rule_type, rule_id, deny_action FROM location_acl_rules",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteAclRule::from).collect())
}

/// Location ACL 规则导出项（包含 location_rule_id 用于关联）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LocationAclRuleExport {
    pub location_rule_id: i64,
    pub rule_type: String,
    pub rule_id: i64,
    pub deny_action: String,
}

/// 查询所有 Location ACL 规则（导出用，包含 location_rule_id）
pub async fn list_all_for_export(
    pool: &SqlitePool,
) -> Result<Vec<LocationAclRuleExport>, CoreError> {
    let rows = sqlx::query_as::<_, (i64, String, i64, String)>(
        "SELECT location_rule_id, rule_type, rule_id, deny_action FROM location_acl_rules",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(
            |(location_rule_id, rule_type, rule_id, deny_action)| LocationAclRuleExport {
                location_rule_id,
                rule_type,
                rule_id,
                deny_action,
            },
        )
        .collect())
}

/// 查询指定 location_rule_id 的所有 ACL 规则
pub async fn list_by_location(
    pool: &SqlitePool,
    location_rule_id: i64,
) -> Result<Vec<RouteAclRule>, CoreError> {
    let rows = sqlx::query_as::<_, LocationAclRuleRow>(
        "SELECT id, location_rule_id, rule_type, rule_id, deny_action \
         FROM location_acl_rules WHERE location_rule_id = ?1",
    )
    .bind(location_rule_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(RouteAclRule::from).collect())
}

/// 批量查询多个 location_rule_id 的 ACL 规则，按 location_rule_id 分组
pub async fn list_by_locations(
    pool: &SqlitePool,
    location_rule_ids: &[i64],
) -> Result<std::collections::HashMap<i64, Vec<RouteAclRule>>, CoreError> {
    if location_rule_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }

    let placeholders: Vec<String> = location_rule_ids
        .iter()
        .enumerate()
        .map(|(i, _)| format!("?{}", i + 1))
        .collect();
    let sql = format!(
        "SELECT id, location_rule_id, rule_type, rule_id, deny_action \
         FROM location_acl_rules WHERE location_rule_id IN ({})",
        placeholders.join(", ")
    );

    let mut query = sqlx::query_as::<_, LocationAclRuleRow>(&sql);
    for &id in location_rule_ids {
        query = query.bind(id);
    }

    let rows = query
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    let mut map: std::collections::HashMap<i64, Vec<RouteAclRule>> =
        std::collections::HashMap::new();
    for row in rows {
        let location_rule_id = row.location_rule_id;
        let rule = RouteAclRule::from(row);
        map.entry(location_rule_id).or_default().push(rule);
    }
    Ok(map)
}

/// 插入一条 location ACL 规则
pub async fn insert(
    pool: &SqlitePool,
    location_rule_id: i64,
    rule_type: &str,
    rule_id: i64,
    deny_action: &str,
) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO location_acl_rules (location_rule_id, rule_type, rule_id, deny_action) \
         VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(location_rule_id)
    .bind(rule_type)
    .bind(rule_id)
    .bind(deny_action)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(format!("插入 Location ACL 规则失败: {}", e)))?;

    Ok(result.last_insert_rowid())
}

/// 删除单条 location ACL 规则
pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_acl_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(format!("删除 Location ACL 规则失败: {}", e)))?;
    Ok(())
}

/// 删除指定 location 的所有单规则 ACL 绑定
pub async fn delete_by_location(pool: &SqlitePool, location_rule_id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_acl_rules WHERE location_rule_id = ?1")
        .bind(location_rule_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(format!("删除 Location ACL 规则失败: {}", e)))?;
    Ok(())
}

/// 通过 ACL 规则 id 查找其所属的 location_rule_id
pub async fn get_location_rule_id(
    pool: &SqlitePool,
    acl_id: i64,
) -> Result<Option<i64>, CoreError> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT location_rule_id FROM location_acl_rules WHERE id = ?1")
            .bind(acl_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(|r| r.0))
}

/// 删除指定域名下所有 location 的 ACL 规则（通过子查询关联 location_rules）
pub async fn delete_by_domain(pool: &SqlitePool, domain: &str) -> Result<(), CoreError> {
    sqlx::query(
        "DELETE FROM location_acl_rules WHERE location_rule_id IN \
         (SELECT id FROM location_rules WHERE domain = ?1)",
    )
    .bind(domain)
    .execute(pool)
    .await
    .map_err(|e| {
        CoreError::Database(format!(
            "删除域名 {} 的 Location ACL 规则失败: {}",
            domain, e
        ))
    })?;
    Ok(())
}

/// 统计指定 ACL 规则被 Location 级绑定的数量
pub async fn count_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<i64, CoreError> {
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM location_acl_rules WHERE rule_type = ?1 AND rule_id = ?2",
    )
    .bind(rule_type)
    .bind(rule_id)
    .fetch_one(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.0)
}

/// 列出引用指定 ACL 规则的 Location 所属域名
pub async fn list_domains_by_rule(
    pool: &SqlitePool,
    rule_type: &str,
    rule_id: i64,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT lr.domain FROM location_rules lr \
         INNER JOIN location_acl_rules lar ON lar.location_rule_id = lr.id \
         WHERE lar.rule_type = ?1 AND lar.rule_id = ?2",
    )
    .bind(rule_type)
    .bind(rule_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.0).collect())
}

// ========== Location 规则组绑定 ==========

#[derive(sqlx::FromRow)]
struct LocationGroupRow {
    id: i64,
    location_rule_id: i64,
    group_id: i64,
}

impl From<LocationGroupRow> for LocationRuleGroup {
    fn from(r: LocationGroupRow) -> Self {
        Self {
            id: Some(r.id),
            location_rule_id: r.location_rule_id,
            group_id: r.group_id,
        }
    }
}

/// 查询指定 location 的规则组绑定
pub async fn list_location_groups(
    pool: &SqlitePool,
    location_rule_id: i64,
) -> Result<Vec<LocationRuleGroup>, CoreError> {
    let rows = sqlx::query_as::<_, LocationGroupRow>(
        "SELECT id, location_rule_id, group_id FROM location_rule_groups WHERE location_rule_id = ?1",
    )
    .bind(location_rule_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(LocationRuleGroup::from).collect())
}

/// 批量查询多个 location 的规则组绑定
pub async fn list_location_groups_batch(
    pool: &SqlitePool,
    location_rule_ids: &[i64],
) -> Result<std::collections::HashMap<i64, Vec<i64>>, CoreError> {
    if location_rule_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }

    // 使用 sqlx::QueryBuilder 构建动态 IN 查询，避免手动拼接占位符
    let mut builder = sqlx::QueryBuilder::new(
        "SELECT id, location_rule_id, group_id FROM location_rule_groups WHERE location_rule_id IN (",
    );
    let mut separated = builder.separated(", ");
    for &id in location_rule_ids {
        separated.push_bind(id);
    }
    builder.push(")");

    let rows = builder
        .build_query_as::<LocationGroupRow>()
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    let mut map: std::collections::HashMap<i64, Vec<i64>> = std::collections::HashMap::new();
    for row in rows {
        map.entry(row.location_rule_id)
            .or_default()
            .push(row.group_id);
    }
    Ok(map)
}

/// Location 规则组导出项（包含 location_rule_id 用于关联）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LocationRuleGroupExport {
    pub location_rule_id: i64,
    pub group_id: i64,
}

/// 查询所有 Location 规则组绑定（导出用）
pub async fn list_all_location_groups_for_export(
    pool: &SqlitePool,
) -> Result<Vec<LocationRuleGroupExport>, CoreError> {
    let rows = sqlx::query_as::<_, (i64, i64)>(
        "SELECT location_rule_id, group_id FROM location_rule_groups",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|(location_rule_id, group_id)| LocationRuleGroupExport {
            location_rule_id,
            group_id,
        })
        .collect())
}

/// 设置指定 location 的规则组绑定（替换模式）
pub async fn set_location_groups(
    pool: &SqlitePool,
    location_rule_id: i64,
    group_ids: &[i64],
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_rule_groups WHERE location_rule_id = ?1")
        .bind(location_rule_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    for &group_id in group_ids {
        sqlx::query(
            "INSERT INTO location_rule_groups (location_rule_id, group_id) VALUES (?1, ?2)",
        )
        .bind(location_rule_id)
        .bind(group_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    }

    Ok(())
}

/// 删除指定 location 的所有规则组绑定
pub async fn delete_location_groups(
    pool: &SqlitePool,
    location_rule_id: i64,
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM location_rule_groups WHERE location_rule_id = ?1")
        .bind(location_rule_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

/// 列出引用指定规则组的 Location 所属域名
pub async fn list_domains_by_location_group(
    pool: &SqlitePool,
    group_id: i64,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT lr.domain FROM location_rules lr \
         INNER JOIN location_rule_groups lrg ON lrg.location_rule_id = lr.id \
         WHERE lrg.group_id = ?1",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// 统计指定规则组被 Location 级绑定的数量
pub async fn count_location_bindings_by_group(
    pool: &SqlitePool,
    group_id: i64,
) -> Result<i64, CoreError> {
    let row: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM location_rule_groups WHERE group_id = ?1")
            .bind(group_id)
            .fetch_one(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.0)
}
