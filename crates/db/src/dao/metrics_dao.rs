use mellona_core::CoreError;
use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Debug, Clone, Serialize)]
pub struct MetricsHourlyRow {
    pub bucket: String,
    pub status_2xx: i64,
    pub status_4xx: i64,
    pub status_5xx: i64,
}

pub async fn upsert(
    pool: &SqlitePool,
    bucket: &str,
    status_2xx: i64,
    status_4xx: i64,
    status_5xx: i64,
) -> Result<(), CoreError> {
    sqlx::query(
        "INSERT INTO metrics_hourly (bucket, status_2xx, status_4xx, status_5xx)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(bucket) DO UPDATE SET
            status_2xx = status_2xx + excluded.status_2xx,
            status_4xx = status_4xx + excluded.status_4xx,
            status_5xx = status_5xx + excluded.status_5xx",
    )
    .bind(bucket)
    .bind(status_2xx)
    .bind(status_4xx)
    .bind(status_5xx)
    .execute(pool)
    .await
    .map_err(|e| {
        CoreError::Database(format!(
            "metrics_hourly UPSERT 失败 (bucket={}): {}",
            bucket, e
        ))
    })?;
    Ok(())
}

pub async fn list_last_24h(pool: &SqlitePool) -> Result<Vec<MetricsHourlyRow>, CoreError> {
    let rows = sqlx::query_as::<_, MetricsHourlyRowSql>(
        "SELECT bucket, status_2xx, status_4xx, status_5xx
         FROM metrics_hourly
         WHERE bucket >= strftime('%Y-%m-%d %H:00', 'now', '-23 hours')
         ORDER BY bucket ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(rows.into_iter().map(|r| r.into_row()).collect())
}

pub async fn cleanup_old(pool: &SqlitePool) -> Result<u64, CoreError> {
    let result = sqlx::query(
        "DELETE FROM metrics_hourly WHERE bucket < strftime('%Y-%m-%d %H:00', 'now', '-24 hours')",
    )
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(result.rows_affected())
}

#[derive(sqlx::FromRow)]
struct MetricsHourlyRowSql {
    bucket: String,
    status_2xx: i64,
    status_4xx: i64,
    status_5xx: i64,
}

impl MetricsHourlyRowSql {
    fn into_row(self) -> MetricsHourlyRow {
        MetricsHourlyRow {
            bucket: self.bucket,
            status_2xx: self.status_2xx,
            status_4xx: self.status_4xx,
            status_5xx: self.status_5xx,
        }
    }
}
