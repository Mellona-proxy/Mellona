use mellona_core::CoreError;
use sqlx::SqlitePool;

#[derive(Debug, Clone)]
pub struct PendingDnsChallenge {
    pub id: i64,
    pub domain: String,
    pub dns_value: String,
    pub dns_provider_id: i64,
    pub created_at: String,
}

pub async fn insert(
    pool: &SqlitePool,
    domain: &str,
    dns_value: &str,
    dns_provider_id: i64,
) -> Result<i64, CoreError> {
    let result = sqlx::query(
        "INSERT INTO pending_dns_challenges (domain, dns_value, dns_provider_id) VALUES (?1, ?2, ?3)",
    )
    .bind(domain)
    .bind(dns_value)
    .bind(dns_provider_id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(result.last_insert_rowid())
}

pub async fn delete_by_id(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM pending_dns_challenges WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<PendingDnsChallenge>, CoreError> {
    let rows = sqlx::query_as::<_, (i64, String, String, i64, String)>(
        "SELECT id, domain, dns_value, dns_provider_id, created_at FROM pending_dns_challenges ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(
            |(id, domain, dns_value, dns_provider_id, created_at)| PendingDnsChallenge {
                id,
                domain,
                dns_value,
                dns_provider_id,
                created_at,
            },
        )
        .collect())
}

pub async fn delete_by_domain_and_value(
    pool: &SqlitePool,
    domain: &str,
    dns_value: &str,
) -> Result<(), CoreError> {
    sqlx::query("DELETE FROM pending_dns_challenges WHERE domain = ?1 AND dns_value = ?2")
        .bind(domain)
        .bind(dns_value)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(())
}
