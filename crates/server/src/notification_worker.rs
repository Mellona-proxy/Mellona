use mellona_core::Event;
use mellona_db::SqlitePool;
use mellona_db::dao::{audit_dao, notifications_dao};
use std::sync::Arc;
use tokio::sync::broadcast;

/// 内存防抖：key = "{event_type}:{channel_id}"，value = 上次发送时间
type DebounceMap = Arc<dashmap::DashMap<String, std::time::Instant>>;

/// 启动通知 Worker：
/// 1. 订阅 EventBus，收到事件后写入审计日志 + 通知队列
/// 2. 定时轮询通知队列，匹配规则并发送
pub fn start(pool: SqlitePool, mut rx: broadcast::Receiver<Event>) {
    let debounce_map: DebounceMap = Arc::new(dashmap::DashMap::new());

    // 启动时验证关键表的 UNIQUE 约束是否存在
    let verify_pool = pool.clone();
    tokio::spawn(async move {
        verify_schema_constraints(&verify_pool).await;
    });

    // Subscriber: EventBus → 审计日志 + 通知队列（仅在有匹配规则时入队）
    let pool_sub = pool.clone();
    tokio::spawn(async move {
        tracing::debug!("通知订阅者已启动");
        loop {
            match rx.recv().await {
                Ok(event) => {
                    // 写审计日志（所有事件统一通过 EventBus，此处是唯一写入点）
                    if let Err(e) = audit_dao::insert(
                        &pool_sub,
                        &event.event_type,
                        &event.target,
                        &event.detail,
                        &event.ip,
                    )
                    .await
                    {
                        tracing::warn!(event_type = %event.event_type, error = %e, "审计日志写入失败");
                    }

                    // 仅在有匹配的已启用规则+渠道时才入通知队列
                    match notifications_dao::list_enabled_rules_with_channel(
                        &pool_sub,
                        &event.event_type,
                    )
                    .await
                    {
                        Ok(rules) if !rules.is_empty() => {
                            if let Err(e) = notifications_dao::enqueue(&pool_sub, &event).await {
                                tracing::warn!(event_type = %event.event_type, error = %e, "通知入队失败");
                            }
                        }
                        Ok(_) => {
                            // 无匹配规则，不入队（通知模块未启用，审计日志已记录）
                        }
                        Err(e) => {
                            tracing::warn!(event_type = %event.event_type, error = %e, "通知规则查询失败");
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(n = n, "通知订阅者 lagging，跳过事件");
                }
                Err(broadcast::error::RecvError::Closed) => {
                    tracing::debug!("EventBus 已关闭，通知订阅者退出");
                    break;
                }
            }
        }
    });

    // Worker: 定时轮询通知队列并发送
    let pool_worker = pool.clone();
    let debounce_worker = debounce_map.clone();
    tokio::spawn(async move {
        tracing::debug!("通知 Worker 已启动");
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            interval.tick().await;
            if let Err(e) = process_pending(&pool_worker, &debounce_worker).await {
                tracing::warn!(error = %e, "通知队列处理失败");
            }
        }
    });

    // Cleanup: 每小时清理 30 天前的已投递通知 + 过期的防抖记录
    let pool_cleanup = pool;
    let debounce_cleanup = debounce_map;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match notifications_dao::cleanup_delivered(&pool_cleanup).await {
                Ok(n) if n > 0 => tracing::debug!(n = n, "清理过期通知记录"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "清理过期通知失败"),
            }
            // 清理超过 1 小时的防抖记录
            let cutoff = std::time::Instant::now() - std::time::Duration::from_secs(3600);
            debounce_cleanup.retain(|_, v| *v > cutoff);
        }
    });
}

/// 处理待发送的通知
async fn process_pending(
    pool: &SqlitePool,
    debounce_map: &DebounceMap,
) -> Result<(), mellona_core::CoreError> {
    let entries = notifications_dao::fetch_pending(pool, 50).await?;

    for entry in entries {
        let title = format!("[Mellona] {}", entry.event_type);
        let message = format!(
            "事件: {}\n目标: {}\n详情: {}",
            entry.event_type,
            entry.target,
            entry.detail.as_deref().unwrap_or("-")
        );

        // 查找匹配的通知规则
        let rules =
            notifications_dao::list_enabled_rules_with_channel(pool, &entry.event_type).await?;

        if rules.is_empty() {
            // 规则已被删除/禁用，标记为 skipped
            notifications_dao::mark_skipped(pool, entry.id).await?;
            continue;
        }

        let mut any_ok = false; // 是否有渠道成功发送
        let mut any_failed = false; // 是否有渠道发送失败
        let mut any_debounced = false; // 是否有渠道被防抖跳过
        let mut last_error = String::new();

        for (rule, channel) in &rules {
            // 内存防抖检查
            if rule.debounce_secs > 0 {
                let debounce_key = format!("{}:{}", entry.event_type, channel.id);
                let debounce_dur = std::time::Duration::from_secs(rule.debounce_secs);
                if let Some(last_sent) = debounce_map.get(&debounce_key) {
                    if last_sent.elapsed() < debounce_dur {
                        tracing::debug!(event_type = %entry.event_type, channel_id = channel.id, "通知被内存防抖跳过");
                        any_debounced = true;
                        continue;
                    }
                }
            }

            // 发送通知
            match mellona_core::notification::send_to_channel(channel, &title, &message).await {
                Ok(()) => {
                    any_ok = true;
                    // 更新内存防抖记录
                    if rule.debounce_secs > 0 {
                        let debounce_key = format!("{}:{}", entry.event_type, channel.id);
                        debounce_map.insert(debounce_key, std::time::Instant::now());
                    }
                }
                Err(e) => {
                    tracing::warn!(event_type = %entry.event_type, channel_id = channel.id, error = %e, "通知发送失败");
                    any_failed = true;
                    last_error = e;
                }
            }
        }

        if any_failed {
            // 有渠道发送失败，标记为 failed（即使部分渠道成功，也需重试失败渠道）
            notifications_dao::mark_failed(pool, entry.id, &last_error).await?;
        } else if any_ok {
            // 所有实际发送的渠道都成功
            notifications_dao::mark_delivered(pool, entry.id).await?;
        } else if any_debounced {
            // 所有渠道都被防抖跳过（无实际发送），标记为 skipped
            notifications_dao::mark_skipped(pool, entry.id).await?;
        } else {
            // 无渠道匹配（不应发生，前面已检查 rules.is_empty()）
            notifications_dao::mark_skipped(pool, entry.id).await?;
        }
    }

    Ok(())
}

/// 启动时验证关键表的 UNIQUE 约束是否存在，缺失则告警
async fn verify_schema_constraints(pool: &SqlitePool) {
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
        let has_unique: bool = match sqlx::query_scalar(&sql).fetch_one(pool).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(table, error = %e, "无法检查 UNIQUE 约束");
                continue;
            }
        };

        if !has_unique {
            tracing::error!(
                table,
                expected_conflict = conflict_cols,
                "⚠️ 表缺少 UNIQUE 约束！ON CONFLICT{} 将失败。请删除数据库重新启动，或手动添加约束。",
                conflict_cols
            );
        } else {
            tracing::debug!(table, "UNIQUE 约束验证通过");
        }
    }
}
