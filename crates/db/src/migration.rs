use mellona_core::CoreError;
use sqlx::SqlitePool;

/// 运行版本化数据库迁移
///
/// 使用 sqlx::migrate!() 宏在编译时嵌入 migrations/ 目录下的 SQL 文件，
/// 运行时自动追踪已应用的迁移（_sqlx_migrations 表），仅执行新增迁移。
pub async fn run(pool: &SqlitePool) -> Result<(), CoreError> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| CoreError::Database(format!("数据库迁移失败: {}", e)))?;

    verify_unique_constraints(pool).await?;
    seed_defaults(pool).await?;

    Ok(())
}

/// 验证关键表的 UNIQUE 约束是否存在
async fn verify_unique_constraints(pool: &SqlitePool) -> Result<(), CoreError> {
    let checks: &[(&str, &str)] = &[
        ("notification_rules", "(event_type, channel_id)"),
        ("notification_queue", "(idempotency_key)"),
        ("acme_accounts", "(email, ca_url)"),
        ("metrics_hourly", "(bucket)"),
    ];

    for (table, conflict_cols) in checks {
        // pragma_index_list 不支持参数绑定，表名为内部硬编码，无注入风险
        let sql = format!(
            "SELECT COUNT(*) > 0 FROM pragma_index_list('{}') WHERE origin = 'u'",
            table
        );
        let has_unique: bool = sqlx::query_scalar(&sql)
            .fetch_one(pool)
            .await
            .map_err(|e| CoreError::Database(format!("验证 {} UNIQUE 约束失败: {}", table, e)))?;

        if !has_unique {
            tracing::error!(
                table,
                expected_conflict = conflict_cols,
                "⚠️ 迁移后验证失败：表缺少 UNIQUE 约束！ON CONFLICT{} 将失败",
                conflict_cols
            );
            return Err(CoreError::Database(format!(
                "表 {} 缺少 UNIQUE 约束 {}，数据库 schema 异常",
                table, conflict_cols
            )));
        } else {
            tracing::debug!(table, "UNIQUE 约束验证通过");
        }
    }

    Ok(())
}

/// 首次启动时种子默认数据（密码、设置项）
async fn seed_defaults(pool: &SqlitePool) -> Result<(), CoreError> {
    let e = |e: sqlx::Error| CoreError::Database(e.to_string());

    let password_hash: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'password_hash'")
            .fetch_optional(pool)
            .await
            .map_err(e)?
            .unwrap_or_default();

    if password_hash.is_empty() {
        let password = generate_random_password(16);
        let hash = bcrypt::hash(&password, bcrypt::DEFAULT_COST)
            .map_err(|e| CoreError::Internal(format!("密码哈希失败: {}", e)))?;

        sqlx::query("INSERT INTO settings (key, value) VALUES ('password_hash', ?1)")
            .bind(&hash)
            .execute(pool)
            .await
            .map_err(e)?;

        println!("========================================");
        println!("Mellona 首次启动，初始密码：{}", password);
        println!("请登录后立即修改密码");
        println!("========================================");
    }

    for key in &[
        "acme_email",
        "acme_ca",
        "default_site_type",
        "default_site_value",
    ] {
        let exists: bool = sqlx::query_scalar("SELECT COUNT(*) > 0 FROM settings WHERE key = ?1")
            .bind(key)
            .fetch_one(pool)
            .await
            .map_err(e)?;
        if !exists {
            let default_value = if *key == "default_site_type" {
                "444"
            } else {
                ""
            };
            sqlx::query("INSERT INTO settings (key, value) VALUES (?1, ?2)")
                .bind(key)
                .bind(default_value)
                .execute(pool)
                .await
                .map_err(e)?;
        }
    }

    Ok(())
}

fn generate_random_password(len: usize) -> String {
    mellona_core::rand_util::generate_random_string(len)
}
