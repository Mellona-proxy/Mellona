use mellona_core::CoreError;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DdnsTask {
    pub id: i64,
    pub name: String,
    pub dns_provider_id: i64,
    pub domains: String,
    pub record_type: String,
    pub ip_source: String,
    pub ip_detect_url: String,
    pub manual_ip: String,
    pub ttl: u32,
    pub check_interval: u32,
    pub last_ip: String,
    pub last_check_at: String,
    pub last_update_at: String,
    pub last_result: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

fn row_to_task(row: &sqlx::sqlite::SqliteRow) -> DdnsTask {
    DdnsTask {
        id: row.get("id"),
        name: row.get("name"),
        dns_provider_id: row.get("dns_provider_id"),
        domains: row.get("domains"),
        record_type: row.get("record_type"),
        ip_source: row.get("ip_source"),
        ip_detect_url: row.get("ip_detect_url"),
        manual_ip: row.get("manual_ip"),
        ttl: row.get("ttl"),
        check_interval: row.get("check_interval"),
        last_ip: row.get("last_ip"),
        last_check_at: row.get("last_check_at"),
        last_update_at: row.get("last_update_at"),
        last_result: row.get("last_result"),
        enabled: row.get::<i32, _>("enabled") == 1,
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DdnsTaskCreate {
    pub name: String,
    pub dns_provider_id: i64,
    pub domains: String,
    pub record_type: Option<String>,
    pub ip_source: Option<String>,
    pub ip_detect_url: Option<String>,
    pub manual_ip: Option<String>,
    pub ttl: Option<u32>,
    pub check_interval: Option<u32>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DdnsTaskUpdate {
    pub name: Option<String>,
    pub dns_provider_id: Option<i64>,
    pub domains: Option<String>,
    pub record_type: Option<String>,
    pub ip_source: Option<String>,
    pub ip_detect_url: Option<String>,
    pub manual_ip: Option<String>,
    pub ttl: Option<u32>,
    pub check_interval: Option<u32>,
    pub enabled: Option<bool>,
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<DdnsTask>, CoreError> {
    let rows = sqlx::query(
        "SELECT id, name, dns_provider_id, domains, record_type, ip_source, ip_detect_url, manual_ip, ttl, check_interval, last_ip, last_check_at, last_update_at, last_result, enabled, created_at, updated_at FROM ddns_tasks ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.iter().map(row_to_task).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<Option<DdnsTask>, CoreError> {
    let row = sqlx::query(
        "SELECT id, name, dns_provider_id, domains, record_type, ip_source, ip_detect_url, manual_ip, ttl, check_interval, last_ip, last_check_at, last_update_at, last_result, enabled, created_at, updated_at FROM ddns_tasks WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(|r| row_to_task(&r)))
}

pub async fn list_enabled(pool: &SqlitePool) -> Result<Vec<DdnsTask>, CoreError> {
    let rows = sqlx::query(
        "SELECT id, name, dns_provider_id, domains, record_type, ip_source, ip_detect_url, manual_ip, ttl, check_interval, last_ip, last_check_at, last_update_at, last_result, enabled, created_at, updated_at FROM ddns_tasks WHERE enabled = 1 ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.iter().map(row_to_task).collect())
}

pub async fn create(pool: &SqlitePool, req: &DdnsTaskCreate) -> Result<i64, CoreError> {
    let record_type = req.record_type.as_deref().unwrap_or("A");
    let ip_source = req.ip_source.as_deref().unwrap_or("auto");
    let ip_detect_url = req.ip_detect_url.as_deref().unwrap_or("");
    let manual_ip = req.manual_ip.as_deref().unwrap_or("");
    let ttl = req.ttl.unwrap_or(300);
    let check_interval = req.check_interval.unwrap_or(300);
    let enabled = req.enabled.unwrap_or(true) as i32;

    let result = sqlx::query(
        "INSERT INTO ddns_tasks (name, dns_provider_id, domains, record_type, ip_source, ip_detect_url, manual_ip, ttl, check_interval, enabled) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(&req.name)
    .bind(req.dns_provider_id)
    .bind(&req.domains)
    .bind(record_type)
    .bind(ip_source)
    .bind(ip_detect_url)
    .bind(manual_ip)
    .bind(ttl)
    .bind(check_interval)
    .bind(enabled)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, req: &DdnsTaskUpdate) -> Result<(), CoreError> {
    let existing = get_by_id(pool, id)
        .await?
        .ok_or_else(|| CoreError::NotFound("DDNS 任务不存在".to_string()))?;

    let name = req.name.as_deref().unwrap_or(&existing.name);
    let dns_provider_id = req.dns_provider_id.unwrap_or(existing.dns_provider_id);
    let domains = req.domains.as_deref().unwrap_or(&existing.domains);
    let record_type = req.record_type.as_deref().unwrap_or(&existing.record_type);
    let ip_source = req.ip_source.as_deref().unwrap_or(&existing.ip_source);
    let ip_detect_url = req
        .ip_detect_url
        .as_deref()
        .unwrap_or(&existing.ip_detect_url);
    let manual_ip = req.manual_ip.as_deref().unwrap_or(&existing.manual_ip);
    let ttl = req.ttl.unwrap_or(existing.ttl);
    let check_interval = req.check_interval.unwrap_or(existing.check_interval);
    let enabled = req.enabled.unwrap_or(existing.enabled) as i32;

    sqlx::query(
        "UPDATE ddns_tasks SET name = ?1, dns_provider_id = ?2, domains = ?3, record_type = ?4, ip_source = ?5, ip_detect_url = ?6, manual_ip = ?7, ttl = ?8, check_interval = ?9, enabled = ?10, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?11",
    )
    .bind(name)
    .bind(dns_provider_id)
    .bind(domains)
    .bind(record_type)
    .bind(ip_source)
    .bind(ip_detect_url)
    .bind(manual_ip)
    .bind(ttl)
    .bind(check_interval)
    .bind(enabled)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM ddns_tasks WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound("DDNS 任务不存在".to_string()));
    }

    Ok(())
}

pub async fn update_last_result(
    pool: &SqlitePool,
    id: i64,
    last_ip: &str,
    last_result: &str,
) -> Result<(), CoreError> {
    sqlx::query(
        "UPDATE ddns_tasks SET last_ip = ?1, last_check_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), last_update_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), last_result = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?3",
    )
    .bind(last_ip)
    .bind(last_result)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}

pub async fn update_last_check(
    pool: &SqlitePool,
    id: i64,
    last_ip: &str,
    last_result: &str,
) -> Result<(), CoreError> {
    sqlx::query(
        "UPDATE ddns_tasks SET last_ip = ?1, last_check_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), last_result = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?3",
    )
    .bind(last_ip)
    .bind(last_result)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}
