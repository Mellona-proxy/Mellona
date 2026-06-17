use mellona_core::CoreError;
use mellona_core::types::StreamEntry;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct StreamRow {
    name: String,
    listen_port: i64,
    target_addr: String,
    target_port: i64,
    protocol: String,
    tls_enabled: i64,
    tls_mode: String,
    cert_path: Option<String>,
    key_path: Option<String>,
    enabled: i64,
}

impl From<StreamRow> for StreamEntry {
    fn from(r: StreamRow) -> Self {
        Self {
            name: r.name,
            listen_port: r.listen_port as u16,
            target_addr: r.target_addr,
            target_port: r.target_port as u16,
            protocol: r.protocol,
            tls_enabled: r.tls_enabled != 0,
            tls_mode: r.tls_mode,
            cert_path: r.cert_path,
            key_path: r.key_path,
            enabled: r.enabled != 0,
        }
    }
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<StreamEntry>, CoreError> {
    let rows = sqlx::query_as::<_, StreamRow>(
        "SELECT name, listen_port, target_addr, target_port, protocol, \
         tls_enabled, tls_mode, cert_path, key_path, enabled \
         FROM streams",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(StreamEntry::from).collect())
}

pub async fn insert(pool: &SqlitePool, entry: &StreamEntry) -> Result<(), CoreError> {
    sqlx::query(
        "INSERT INTO streams (name, listen_port, target_addr, target_port, protocol, \
         tls_enabled, tls_mode, cert_path, key_path, enabled) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(&entry.name)
    .bind(entry.listen_port as i64)
    .bind(&entry.target_addr)
    .bind(entry.target_port as i64)
    .bind(&entry.protocol)
    .bind(entry.tls_enabled as i64)
    .bind(&entry.tls_mode)
    .bind(&entry.cert_path)
    .bind(&entry.key_path)
    .bind(entry.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err)
            if db_err.code().is_some_and(|c| c == "2067" || c == "1555") =>
        {
            if db_err.message().contains("listen_port") {
                CoreError::Conflict(format!("端口已被占用: {}", entry.listen_port))
            } else {
                CoreError::Conflict(format!("转发规则已存在: {}", entry.name))
            }
        }
        _ => CoreError::Database(e.to_string()),
    })?;

    Ok(())
}

pub async fn update(pool: &SqlitePool, name: &str, entry: &StreamEntry) -> Result<(), CoreError> {
    let result = sqlx::query(
        "UPDATE streams SET listen_port=?2, target_addr=?3, target_port=?4, protocol=?5, \
         tls_enabled=?6, tls_mode=?7, cert_path=?8, key_path=?9, enabled=?10, \
         updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE name=?1",
    )
    .bind(name)
    .bind(entry.listen_port as i64)
    .bind(&entry.target_addr)
    .bind(entry.target_port as i64)
    .bind(&entry.protocol)
    .bind(entry.tls_enabled as i64)
    .bind(&entry.tls_mode)
    .bind(&entry.cert_path)
    .bind(&entry.key_path)
    .bind(entry.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err)
            if db_err.code().is_some_and(|c| c == "2067" || c == "1555") =>
        {
            if db_err.message().contains("listen_port") {
                CoreError::Conflict(format!("端口已被占用: {}", entry.listen_port))
            } else {
                CoreError::Conflict(format!("转发规则已存在: {}", entry.name))
            }
        }
        _ => CoreError::Database(e.to_string()),
    })?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("转发规则不存在: {}", name)));
    }

    Ok(())
}

pub async fn delete(pool: &SqlitePool, name: &str) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM streams WHERE name = ?1")
        .bind(name)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("转发规则不存在: {}", name)));
    }

    Ok(())
}
