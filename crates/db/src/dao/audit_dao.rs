use mellona_core::CoreError;
use mellona_core::types::AuditLogEntry;
use sqlx::SqlitePool;

pub async fn insert(
    pool: &SqlitePool,
    action: &str,
    target: &str,
    detail: &str,
    ip: &str,
) -> Result<(), CoreError> {
    sqlx::query("INSERT INTO audit_logs (action, target, detail, ip) VALUES (?1, ?2, ?3, ?4)")
        .bind(action)
        .bind(target)
        .bind(detail)
        .bind(ip)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

pub async fn list(
    pool: &SqlitePool,
    page: u64,
    page_size: u64,
    action_filter: Option<&str>,
    actions_filter: Option<&[String]>,
) -> Result<(Vec<AuditLogEntry>, u64), CoreError> {
    let offset = (page.saturating_sub(1)) * page_size;

    // 动态构建 WHERE 条件，避免 3 种过滤组合的重复 SQL
    let mut where_sql = String::new();
    let mut count_sql = "SELECT COUNT(*) FROM audit_logs".to_string();
    let mut select_sql =
        "SELECT id, action, target, detail, ip, created_at FROM audit_logs".to_string();

    // 优先使用 actions_filter（IN 子句），其次 action_filter（单值）
    let use_actions = actions_filter.is_some_and(|a| !a.is_empty());

    if use_actions {
        let actions = actions_filter.unwrap();
        let placeholders: Vec<&str> = actions.iter().map(|_| "?").collect();
        where_sql = format!(" WHERE action IN ({})", placeholders.join(","));
    } else if let Some(_action) = action_filter {
        where_sql = " WHERE action = ?".to_string();
    }

    count_sql.push_str(&where_sql);
    select_sql.push_str(&where_sql);
    select_sql.push_str(" ORDER BY id DESC LIMIT ? OFFSET ?");

    // COUNT 查询
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if use_actions {
        for a in actions_filter.unwrap() {
            count_q = count_q.bind(a);
        }
    } else if let Some(action) = action_filter {
        count_q = count_q.bind(action);
    }
    let total = count_q
        .fetch_one(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))? as u64;

    // SELECT 查询
    let mut select_q = sqlx::query_as::<_, AuditLogRow>(&select_sql);
    if use_actions {
        for a in actions_filter.unwrap() {
            select_q = select_q.bind(a);
        }
    } else if let Some(action) = action_filter {
        select_q = select_q.bind(action);
    }
    let rows = select_q
        .bind(page_size as i64)
        .bind(offset as i64)
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    let items = rows.into_iter().map(|r| r.into_entry()).collect();
    Ok((items, total))
}

pub async fn cleanup(
    pool: &SqlitePool,
    keep_days: u64,
    actions_filter: Option<&[String]>,
) -> Result<u64, CoreError> {
    let cutoff_expr = format!("-{} days", keep_days);
    if let Some(actions) = actions_filter {
        let placeholders: Vec<&str> = actions.iter().map(|_| "?").collect();
        let sql = format!(
            "DELETE FROM audit_logs WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ','now', ?1) AND action IN ({})",
            placeholders.join(",")
        );
        let mut q = sqlx::query(&sql).bind(&cutoff_expr);
        for a in actions {
            q = q.bind(a);
        }
        let result = q
            .execute(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(result.rows_affected())
    } else {
        let result = sqlx::query(
            "DELETE FROM audit_logs WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ','now', ?1)",
        )
        .bind(&cutoff_expr)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(result.rows_affected())
    }
}

#[derive(sqlx::FromRow)]
struct AuditLogRow {
    id: i64,
    action: String,
    target: String,
    detail: String,
    ip: String,
    created_at: String,
}

impl AuditLogRow {
    fn into_entry(self) -> AuditLogEntry {
        AuditLogEntry {
            id: self.id,
            action: self.action,
            target: self.target,
            detail: self.detail,
            ip: self.ip,
            created_at: self.created_at,
        }
    }
}
