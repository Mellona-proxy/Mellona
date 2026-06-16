use mellona_core::CoreError;
use mellona_core::EncryptedCredential;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProvider {
    pub id: i64,
    pub provider: String,
    pub name: String,
    pub credentials: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProviderCreate {
    pub provider: String,
    pub name: String,
    pub credentials: String,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProviderUpdate {
    pub name: Option<String>,
    pub credentials: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<DnsProvider>, CoreError> {
    let rows = sqlx::query_as::<_, (i64, String, String, String, bool, String, String)>(
        "SELECT id, provider, name, credentials, enabled, created_at, updated_at FROM dns_providers ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(
            |(id, provider, name, credentials, enabled, created_at, updated_at)| DnsProvider {
                id,
                provider,
                name,
                credentials,
                enabled,
                created_at,
                updated_at,
            },
        )
        .collect())
}

pub async fn get_by_id(pool: &SqlitePool, id: i64) -> Result<Option<DnsProvider>, CoreError> {
    let row = sqlx::query_as::<_, (i64, String, String, String, bool, String, String)>(
        "SELECT id, provider, name, credentials, enabled, created_at, updated_at FROM dns_providers WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(row.map(
        |(id, provider, name, credentials, enabled, created_at, updated_at)| DnsProvider {
            id,
            provider,
            name,
            credentials,
            enabled,
            created_at,
            updated_at,
        },
    ))
}

pub async fn create(pool: &SqlitePool, req: &DnsProviderCreate) -> Result<i64, CoreError> {
    let encrypted = EncryptedCredential::encrypt(&req.credentials)?;

    let enabled = req.enabled.unwrap_or(true) as i32;

    let result = sqlx::query(
        "INSERT INTO dns_providers (provider, name, credentials, enabled) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&req.provider)
    .bind(&req.name)
    .bind(encrypted.to_stored())
    .bind(enabled)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    let id = result.last_insert_rowid();
    tracing::debug!(provider = %req.provider, id = id, "DNS Provider 已创建");
    Ok(id)
}

pub async fn update(pool: &SqlitePool, id: i64, req: &DnsProviderUpdate) -> Result<(), CoreError> {
    let existing = get_by_id(pool, id)
        .await?
        .ok_or_else(|| CoreError::NotFound("DNS Provider 不存在".to_string()))?;

    let name = req.name.as_deref().unwrap_or(&existing.name);
    let enabled = req.enabled.unwrap_or(existing.enabled) as i32;

    if let Some(ref creds) = req.credentials {
        let encrypted = EncryptedCredential::encrypt(creds)?;
        sqlx::query(
            "UPDATE dns_providers SET name = ?1, credentials = ?2, enabled = ?3, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?4",
        )
        .bind(name)
        .bind(encrypted.to_stored())
        .bind(enabled)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    } else {
        sqlx::query(
            "UPDATE dns_providers SET name = ?1, enabled = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?3",
        )
        .bind(name)
        .bind(enabled)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    }

    Ok(())
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM dns_providers WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound("DNS Provider 不存在".to_string()));
    }

    Ok(())
}

pub async fn get_decrypted_credentials(
    pool: &SqlitePool,
    id: i64,
) -> Result<Option<String>, CoreError> {
    let row = get_by_id(pool, id).await?;
    match row {
        Some(provider) => {
            if !provider.enabled {
                return Err(CoreError::BadRequest("DNS Provider 已禁用".to_string()));
            }
            let cred = EncryptedCredential::from_stored(&provider.credentials)?;
            let decrypted = cred.decrypt()?;
            tracing::debug!(id = id, provider = %provider.provider, "DNS Provider 凭证解密成功");
            Ok(Some(decrypted))
        }
        None => Ok(None),
    }
}

pub async fn has_any(pool: &SqlitePool) -> Result<bool, CoreError> {
    let count: bool = sqlx::query_scalar("SELECT COUNT(*) > 0 FROM dns_providers")
        .fetch_one(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(count)
}

pub async fn list_credentials(pool: &SqlitePool) -> Result<Vec<(i64, String)>, CoreError> {
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, credentials FROM dns_providers")
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows)
}

pub async fn update_credentials(
    pool: &SqlitePool,
    id: i64,
    credentials: &str,
) -> Result<(), CoreError> {
    sqlx::query("UPDATE dns_providers SET credentials = ?1 WHERE id = ?2")
        .bind(credentials)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}
