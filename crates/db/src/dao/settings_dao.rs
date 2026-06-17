use mellona_core::CoreError;
use sqlx::SqlitePool;

pub async fn get(pool: &SqlitePool, key: &str) -> Result<String, CoreError> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(value.unwrap_or_default())
}

pub async fn set(pool: &SqlitePool, key: &str, value: &str) -> Result<(), CoreError> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(format!("settings UPSERT 失败 (key={}): {}", key, e)))?;

    Ok(())
}

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<(String, String)>, CoreError> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT key, value FROM settings ORDER BY key")
            .fetch_all(pool)
            .await
            .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows)
}

pub async fn list_keys(pool: &SqlitePool) -> Result<Vec<String>, CoreError> {
    let keys: Vec<String> = sqlx::query_scalar("SELECT key FROM settings ORDER BY key")
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(keys)
}

pub async fn get_jwt_secret(pool: &SqlitePool) -> Result<String, CoreError> {
    let secret: Option<String> = sqlx::query_scalar("SELECT secret FROM jwt_secret LIMIT 1")
        .fetch_optional(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    secret.ok_or_else(|| CoreError::Internal("JWT secret 未初始化".to_string()))
}

pub async fn ensure_jwt_secret(pool: &SqlitePool) -> Result<String, CoreError> {
    let existing: Option<String> = sqlx::query_scalar("SELECT secret FROM jwt_secret LIMIT 1")
        .fetch_optional(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if let Some(secret) = existing {
        return Ok(secret);
    }

    let secret = mellona_core::rand_util::generate_random_string(32);

    sqlx::query("DELETE FROM jwt_secret")
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    sqlx::query("INSERT INTO jwt_secret (id, secret) VALUES (1, ?1)")
        .bind(&secret)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(secret)
}
