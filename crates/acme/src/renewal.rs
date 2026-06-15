use mellona_core::Event;
use mellona_core::SharedState;
use mellona_db::SqlitePool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(86400);
/// 过期证书自动清理阈值（天）
const EXPIRED_CLEANUP_DAYS: u32 = 7;

pub fn start_renewal_task(shared: Arc<SharedState>, pool: SqlitePool, cancel: CancellationToken) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(RENEWAL_CHECK_INTERVAL);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    run_renewal_check(&shared, &pool).await;
                    run_expired_cleanup(&shared, &pool).await;
                }
                _ = cancel.cancelled() => {
                    tracing::debug!("证书续签任务收到停机信号");
                    break;
                }
            }
        }
    });
    tracing::debug!("证书自动续签任务已启动 (每24小时检查)");
}

async fn run_renewal_check(shared: &Arc<SharedState>, pool: &SqlitePool) {
    tracing::debug!("开始检查证书到期时间...");

    // 1. 标记已过期证书：auto_renew=false + 发事件
    mark_expired_certs(shared, pool).await;

    // 2. 续签即将到期的证书（带并发控制）
    renew_expiring_certs(shared, pool).await;
}

/// 扫描已过期证书，标记 auto_renew=false 并发射事件
async fn mark_expired_certs(shared: &Arc<SharedState>, pool: &SqlitePool) {
    let expired = match mellona_db::dao::certs_dao::list_expired(pool).await {
        Ok(certs) => certs,
        Err(e) => {
            tracing::warn!("查询已过期证书失败: {}", e);
            return;
        }
    };

    for cert in &expired {
        if !cert.auto_renew {
            continue; // 已经标记过了
        }

        tracing::warn!(
            domain = %cert.domain,
            "证书已过期，关闭自动续签"
        );

        // 关闭自动续签，避免反复尝试续签已过期的证书
        let mut updated = cert.clone();
        updated.auto_renew = false;
        if let Err(e) = mellona_db::dao::certs_dao::upsert(pool, &updated).await {
            tracing::warn!(domain = %cert.domain, "更新证书记录失败: {}", e);
        }

        // 从内存中移除过期证书
        shared.certs.remove(&cert.domain);

        // 关联路由：关闭 SSL 并清除证书引用（与吊销逻辑一致）
        if let Some(mut entry) = shared.routes.get_mut(&cert.domain) {
            entry.ssl_enabled = false;
            entry.ssl_cert_id = None;
            entry.cert_path = None;
            entry.key_path = None;
            let route_updated = entry.value().clone();
            drop(entry);
            if let Err(e) =
                mellona_db::dao::routes_dao::update(pool, &cert.domain, &route_updated).await
            {
                tracing::warn!(domain = %cert.domain, "过期证书后路由 SSL 状态持久化失败: {}", e);
            }
        }

        // 发射证书过期事件
        shared.event_bus.emit(Event::new(
            "cert_expired",
            &cert.domain,
            "证书已过期，自动续签已关闭",
        ));
    }
}

/// 续签即将到期的证书，使用 Semaphore 控制并发数
async fn renew_expiring_certs(shared: &Arc<SharedState>, pool: &SqlitePool) {
    // 读取全局续签提前天数设置
    let global_renew_days: u32 = shared
        .get_setting("cert_renew_before_days")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    // 读取续签并发上限（默认 3）
    let max_concurrent: usize = shared
        .get_setting("cert_renew_concurrency")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);

    // 查询范围取全局设置的2倍，确保不遗漏（精确判断用每个证书自己的 renew_before_days）
    let query_days = global_renew_days * 2;
    let due_certs = match mellona_db::dao::certs_dao::list_due_for_renewal(pool, query_days).await {
        Ok(certs) => certs,
        Err(e) => {
            tracing::warn!("查询待续签证书失败: {}", e);
            return;
        }
    };

    if due_certs.is_empty() {
        return;
    }

    // 使用 Semaphore 限制同时续签的证书数量，避免触发 ACME 速率限制
    let semaphore = Arc::new(Semaphore::new(max_concurrent));
    let mut join_handles = Vec::new();

    for cert_entry in due_certs {
        // 证书有单独配置时（renew_before_days > 0）优先用证书的，否则用全局设置
        let renew_before = if cert_entry.renew_before_days > 0 {
            cert_entry.renew_before_days
        } else {
            global_renew_days
        };
        if !is_cert_expiring_soon(&cert_entry.cert_path, renew_before) {
            continue;
        }

        let domain = &cert_entry.domain;
        tracing::info!(domain = %domain, renew_before = renew_before, "证书即将到期，开始续签");

        // 通过 EventBus 发射证书即将过期事件
        shared.event_bus.emit(Event::new(
            "cert_expiring",
            domain,
            &format!("{}天内到期", renew_before),
        ));

        let email = shared.get_setting("acme_email").unwrap_or_default();
        if email.is_empty() {
            tracing::warn!(domain = %domain, "ACME 邮箱未配置，跳过续签");
            continue;
        }

        let shared_c = shared.clone();
        let pool_c = pool.clone();
        let domain_c = domain.clone();
        let challenge_type = cert_entry.challenge_type.clone();
        let dns_provider_id = cert_entry.dns_provider_id;
        let sem = semaphore.clone();

        let handle = tokio::spawn(async move {
            // 获取信号量许可，限制并发续签数
            let _permit = sem.acquire().await.unwrap();

            let result = if challenge_type == "dns-01" {
                match dns_provider_id {
                    Some(pid) => {
                        crate::issuer::issue_cert_dns(&domain_c, &email, pid, &shared_c, &pool_c)
                            .await
                    }
                    None => {
                        tracing::error!(domain = %domain_c, "DNS-01 证书缺少 dns_provider_id，无法续签");
                        Err("DNS-01 证书缺少 dns_provider_id，无法续签".to_string())
                    }
                }
            } else {
                crate::issuer::issue_cert(&domain_c, &email, &shared_c, &pool_c).await
            };
            match result {
                Ok(_) => {
                    tracing::info!(domain = %domain_c, "证书续签成功");
                    shared_c
                        .issue_status
                        .insert(domain_c.clone(), mellona_core::types::IssueStatus::Success);
                    shared_c
                        .event_bus
                        .emit(Event::new("cert_renew", &domain_c, "success"));
                }
                Err(e) => {
                    tracing::error!(domain = %domain_c, error = %e, "证书续签失败");
                    shared_c.issue_status.insert(
                        domain_c.clone(),
                        mellona_core::types::IssueStatus::Failed(e.to_string()),
                    );
                    shared_c.event_bus.emit(Event::new(
                        "cert_renew",
                        &domain_c,
                        &format!("failed: {}", e),
                    ));
                }
            }
        });
        join_handles.push(handle);
    }

    // 等待所有续签任务完成
    for handle in join_handles {
        if let Err(e) = handle.await {
            tracing::warn!(error = %e, "续签任务异常退出");
        }
    }
}

/// 清理过期超过 EXPIRED_CLEANUP_DAYS 天的证书记录和文件
async fn run_expired_cleanup(shared: &Arc<SharedState>, pool: &SqlitePool) {
    let expired_certs =
        match mellona_db::dao::certs_dao::list_expired_before(pool, EXPIRED_CLEANUP_DAYS).await {
            Ok(certs) => certs,
            Err(e) => {
                tracing::warn!(error = %e, "查询过期证书失败");
                return;
            }
        };

    if expired_certs.is_empty() {
        return;
    }

    tracing::debug!(
        count = expired_certs.len(),
        days = EXPIRED_CLEANUP_DAYS,
        "开始清理过期证书"
    );

    for cert in &expired_certs {
        // 从内存中移除
        shared.certs.remove(&cert.domain);

        // 清理证书文件
        let cert_dir = std::path::Path::new("/etc/certs/acme").join(&cert.domain);
        if std::path::Path::new(&cert_dir).exists() {
            if let Err(e) = std::fs::remove_dir_all(&cert_dir) {
                tracing::warn!(domain = %cert.domain, error = %e, "清理证书目录失败");
            }
        }

        // 删除 DB 记录
        match mellona_db::dao::certs_dao::delete_by_id(pool, cert.id).await {
            Ok(_) => {
                tracing::debug!(domain = %cert.domain, "过期证书记录已清理");
                shared.event_bus.emit(Event::new(
                    "cert_cleanup",
                    &cert.domain,
                    "过期证书已自动清理",
                ));
            }
            Err(e) => {
                tracing::warn!(domain = %cert.domain, error = %e, "删除过期证书记录失败");
            }
        }
    }
}

fn is_cert_expiring_soon(cert_path: &str, renew_before_days: u32) -> bool {
    let cert_bytes = match std::fs::read(cert_path) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let stack = match openssl::x509::X509::stack_from_pem(&cert_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let cert = match stack.first() {
        Some(c) => c,
        None => return false,
    };

    match openssl::asn1::Asn1Time::days_from_now(renew_before_days) {
        Ok(threshold) => cert.not_after() < threshold.as_ref(),
        Err(_) => false,
    }
}
