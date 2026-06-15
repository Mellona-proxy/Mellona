use mellona_core::CoreError;
use mellona_core::EncryptedCredential;
use sqlx::SqlitePool;

pub async fn get_credentials(
    pool: &SqlitePool,
    email: &str,
    ca_url: &str,
) -> Result<Option<String>, CoreError> {
    let encrypted: Option<String> = sqlx::query_scalar(
        "SELECT credentials FROM acme_accounts WHERE email = ?1 AND ca_url = ?2",
    )
    .bind(email)
    .bind(ca_url)
    .fetch_optional(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    match encrypted {
        Some(enc) => {
            let cred = EncryptedCredential::from_stored(&enc)?;
            let decrypted = cred.decrypt()?;
            tracing::debug!(email = email, "ACME 账户凭证解密成功");
            Ok(Some(decrypted))
        }
        None => Ok(None),
    }
}

pub async fn save_credentials(
    pool: &SqlitePool,
    email: &str,
    ca_url: &str,
    credentials: &str,
) -> Result<(), CoreError> {
    let encrypted = EncryptedCredential::encrypt(credentials)?;
    tracing::debug!(email = email, "ACME 账户凭证加密成功");

    sqlx::query(
        "INSERT INTO acme_accounts (email, ca_url, credentials) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(email, ca_url) DO UPDATE SET credentials = excluded.credentials",
    )
    .bind(email)
    .bind(ca_url)
    .bind(encrypted.to_stored())
    .execute(pool)
    .await
    .map_err(|e| {
        CoreError::Database(format!(
            "acme_accounts UPSERT 失败 (email={}, ca_url={}): {}",
            email, ca_url, e
        ))
    })?;

    Ok(())
}

pub async fn has_any_with_credentials(pool: &SqlitePool) -> Result<bool, CoreError> {
    let count: bool =
        sqlx::query_scalar("SELECT COUNT(*) > 0 FROM acme_accounts WHERE credentials != ''")
            .fetch_one(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(count)
}

pub async fn list_all_credentials(
    pool: &SqlitePool,
) -> Result<Vec<(i64, String, String)>, CoreError> {
    let rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, email, credentials FROM acme_accounts")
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
    sqlx::query("UPDATE acme_accounts SET credentials = ?1 WHERE id = ?2")
        .bind(credentials)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(())
}
