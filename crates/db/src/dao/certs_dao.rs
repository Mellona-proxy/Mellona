use mellona_core::CoreError;
use mellona_core::types::CertEntry;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct CertRow {
    id: i64,
    domain: String,
    cert_path: String,
    key_path: String,
    expires_at: Option<String>,
    issuer: Option<String>,
    fingerprint: Option<String>,
    auto_renew: bool,
    renew_before_days: i64,
    created_at: Option<String>,
    challenge_type: Option<String>,
    dns_provider_id: Option<i64>,
    revoked: bool,
}

impl From<CertRow> for CertEntry {
    fn from(r: CertRow) -> Self {
        Self {
            id: r.id,
            domain: r.domain,
            cert_path: r.cert_path,
            key_path: r.key_path,
            expires_at: r.expires_at,
            issuer: r.issuer,
            fingerprint: r.fingerprint,
            auto_renew: r.auto_renew,
            renew_before_days: r.renew_before_days as u32,
            created_at: r.created_at,
            challenge_type: r.challenge_type.unwrap_or_else(|| "http-01".to_string()),
            dns_provider_id: r.dns_provider_id,
            revoked: r.revoked,
        }
    }
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<CertEntry>, CoreError> {
    let rows = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked FROM certs",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(CertEntry::from).collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<Option<CertEntry>, CoreError> {
    let row = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked FROM certs WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(CertEntry::from))
}

pub async fn get_by_domain(
    pool: &SqlitePool,
    domain: &str,
) -> Result<Option<CertEntry>, CoreError> {
    let row = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked FROM certs WHERE domain = ?1",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(CertEntry::from))
}

pub async fn upsert(pool: &SqlitePool, entry: &CertEntry) -> Result<i64, CoreError> {
    if entry.id > 0 {
        // 更新已有记录
        sqlx::query(
            "UPDATE certs SET domain=?1, cert_path=?2, key_path=?3, expires_at=?4, \
             issuer=?5, fingerprint=?6, auto_renew=?7, renew_before_days=?8, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now'), \
             challenge_type=?9, dns_provider_id=?10, revoked=?11 \
             WHERE id=?12",
        )
        .bind(&entry.domain)
        .bind(&entry.cert_path)
        .bind(&entry.key_path)
        .bind(&entry.expires_at)
        .bind(&entry.issuer)
        .bind(&entry.fingerprint)
        .bind(entry.auto_renew)
        .bind(entry.renew_before_days as i64)
        .bind(&entry.challenge_type)
        .bind(entry.dns_provider_id)
        .bind(entry.revoked)
        .bind(entry.id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(entry.id)
    } else {
        // 插入新记录
        let result = sqlx::query(
            "INSERT INTO certs (domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, challenge_type, dns_provider_id, revoked) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&entry.domain)
        .bind(&entry.cert_path)
        .bind(&entry.key_path)
        .bind(&entry.expires_at)
        .bind(&entry.issuer)
        .bind(&entry.fingerprint)
        .bind(entry.auto_renew)
        .bind(entry.renew_before_days as i64)
        .bind(&entry.challenge_type)
        .bind(entry.dns_provider_id)
        .bind(entry.revoked)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(result.last_insert_rowid())
    }
}

pub async fn delete(pool: &SqlitePool, domain: &str) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM certs WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("证书不存在: {}", domain)));
    }

    Ok(())
}

pub async fn delete_by_id(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM certs WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("证书记录不存在: {}", id)));
    }

    Ok(())
}

/// 获取需要续签的证书记录（auto_renew=true 且即将到期，排除已吊销的）
pub async fn list_due_for_renewal(
    pool: &SqlitePool,
    within_days: u32,
) -> Result<Vec<CertEntry>, CoreError> {
    let rows = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked \
         FROM certs WHERE auto_renew = 1 AND revoked = 0 AND expires_at IS NOT NULL \
         AND datetime(expires_at) <= strftime('%Y-%m-%dT%H:%M:%SZ','now', '+' || ?1 || ' days')",
    )
    .bind(within_days as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(CertEntry::from).collect())
}

/// 获取已过期的证书记录（expires_at < now，排除已吊销的）
pub async fn list_expired(pool: &SqlitePool) -> Result<Vec<CertEntry>, CoreError> {
    let rows = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked \
         FROM certs WHERE revoked = 0 AND expires_at IS NOT NULL \
         AND datetime(expires_at) < strftime('%Y-%m-%dT%H:%M:%SZ','now')",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(CertEntry::from).collect())
}

/// 获取已过期超过指定天数的证书记录（用于自动清理，排除已吊销的）
pub async fn list_expired_before(
    pool: &SqlitePool,
    days_ago: u32,
) -> Result<Vec<CertEntry>, CoreError> {
    let rows = sqlx::query_as::<_, CertRow>(
        "SELECT id, domain, cert_path, key_path, expires_at, issuer, fingerprint, auto_renew, renew_before_days, created_at, challenge_type, dns_provider_id, revoked \
         FROM certs WHERE revoked = 0 AND expires_at IS NOT NULL \
         AND datetime(expires_at) <= strftime('%Y-%m-%dT%H:%M:%SZ','now', '-' || ?1 || ' days')",
    )
    .bind(days_ago as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(CertEntry::from).collect())
}
