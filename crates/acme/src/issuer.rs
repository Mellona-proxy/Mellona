use mellona_core::SharedState;
use mellona_core::types::IssueStatus;
use mellona_db::SqlitePool;
use std::os::unix::fs::PermissionsExt;

pub async fn issue_cert(
    domain: &str,
    email: &str,
    shared: &std::sync::Arc<SharedState>,
    db: &SqlitePool,
) -> Result<(), String> {
    shared
        .issue_status
        .insert(domain.to_string(), IssueStatus::Pending);
    tracing::info!(domain = domain, "开始签发证书");

    let max_retries = 3;
    for attempt in 1..=max_retries {
        match do_issue_cert(domain, email, shared, db).await {
            Ok(_) => {
                tracing::info!(domain = domain, "证书签发成功");
                shared
                    .issue_status
                    .insert(domain.to_string(), IssueStatus::Success);
                return Ok(());
            }
            Err(e) => {
                if is_rate_limited(&e) {
                    tracing::warn!(domain = domain, "证书签发遇到速率限制，放弃重试: {}", e);
                    shared
                        .issue_status
                        .insert(domain.to_string(), IssueStatus::Failed(e.clone()));
                    return Err(e);
                }
                if attempt < max_retries {
                    tracing::warn!(
                        domain = domain,
                        "证书签发失败 (第{}次): {}，{}秒后重试",
                        attempt,
                        e,
                        attempt * 60
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(attempt as u64 * 60)).await;
                } else {
                    shared
                        .issue_status
                        .insert(domain.to_string(), IssueStatus::Failed(e.clone()));
                    return Err(e);
                }
            }
        }
    }

    unreachable!()
}

pub async fn issue_cert_dns(
    domain: &str,
    email: &str,
    dns_provider_id: i64,
    shared: &std::sync::Arc<SharedState>,
    db: &SqlitePool,
) -> Result<(), String> {
    shared
        .issue_status
        .insert(domain.to_string(), IssueStatus::Pending);
    tracing::info!(domain = domain, "开始签发证书 (DNS-01)");

    let max_retries = 3;
    for attempt in 1..=max_retries {
        match tokio::time::timeout(
            std::time::Duration::from_secs(300),
            do_issue_cert_dns(domain, email, dns_provider_id, shared, db),
        )
        .await
        {
            Ok(Ok(_)) => {
                tracing::info!(domain = domain, "证书签发成功 (DNS-01)");
                shared
                    .issue_status
                    .insert(domain.to_string(), IssueStatus::Success);
                return Ok(());
            }
            Ok(Err(e)) => {
                if is_rate_limited(&e) {
                    tracing::warn!(
                        domain = domain,
                        "证书签发遇到速率限制 (DNS-01)，放弃重试: {}",
                        e
                    );
                    shared
                        .issue_status
                        .insert(domain.to_string(), IssueStatus::Failed(e.clone()));
                    return Err(e);
                }
                if attempt < max_retries {
                    tracing::warn!(
                        domain = domain,
                        "证书签发失败 (DNS-01, 第{}次): {}，{}秒后重试",
                        attempt,
                        e,
                        attempt * 60
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(attempt as u64 * 60)).await;
                } else {
                    shared
                        .issue_status
                        .insert(domain.to_string(), IssueStatus::Failed(e.clone()));
                    return Err(e);
                }
            }
            Err(_) => {
                let msg = format!("DNS-01 证书签发超时 (300s, 第{}次)", attempt);
                tracing::warn!(domain = domain, "{}", msg);
                if attempt < max_retries {
                    tokio::time::sleep(std::time::Duration::from_secs(attempt as u64 * 60)).await;
                } else {
                    shared
                        .issue_status
                        .insert(domain.to_string(), IssueStatus::Failed(msg.clone()));
                    return Err(msg);
                }
            }
        }
    }

    unreachable!()
}

/// 检测 ACME 速率限制错误，此类错误不应重试（限制周期为小时/天级别）
fn is_rate_limited(error: &str) -> bool {
    error.contains("rateLimited")
        || error.contains("rate-limited")
        || error.contains("too many certificates")
}

async fn do_issue_cert(
    domain: &str,
    email: &str,
    shared: &std::sync::Arc<SharedState>,
    db: &SqlitePool,
) -> Result<(), String> {
    use instant_acme::{ChallengeType, Identifier, NewOrder};

    let ca = shared
        .get_setting("acme_ca")
        .unwrap_or_else(|| "letsencrypt".to_string());
    let ca_url = crate::account::resolve_ca_url(&ca);

    let account = crate::account::get_or_create_account(email, ca_url, db).await?;

    let identifiers = vec![Identifier::Dns(domain.to_string())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| format!("下单失败: {}", e))?;

    let mut token_to_clean = String::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.map_err(|e| format!("获取授权失败: {}", e))?;

        if authz.status != instant_acme::AuthorizationStatus::Pending {
            continue;
        }

        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or("没有 HTTP-01 challenge")?;

        let token = challenge.token.clone();
        let key_auth = challenge.key_authorization().as_str().to_string();

        token_to_clean = token.clone();
        shared.acme_tokens.insert(token.clone(), key_auth);
        tracing::debug!("已注入 ACME token: {}", token);

        challenge
            .set_ready()
            .await
            .map_err(|e| format!("设置 challenge 失败: {}", e))?;
    }

    let poll_result = order
        .poll_ready(&instant_acme::RetryPolicy::default())
        .await;

    // 无论 poll_ready 成功与否，都清理 token，避免 panic/错误导致内存泄漏
    if !token_to_clean.is_empty() {
        shared.acme_tokens.remove(&token_to_clean);
    }

    let status = poll_result.map_err(|e| format!("等待验证失败: {}", e))?;

    if status != instant_acme::OrderStatus::Ready {
        return Err(format!("验证失败，订单状态: {:?}", status));
    }

    let private_key_pem = order
        .finalize()
        .await
        .map_err(|e| format!("finalize 失败: {}", e))?;

    let cert_chain_pem = order
        .poll_certificate(&instant_acme::RetryPolicy::default())
        .await
        .map_err(|e| format!("获取证书失败: {}", e))?;

    save_cert(
        domain,
        shared,
        db,
        &cert_chain_pem,
        &private_key_pem,
        "http-01",
        None,
    )
    .await
}

async fn do_issue_cert_dns(
    domain: &str,
    email: &str,
    dns_provider_id: i64,
    shared: &std::sync::Arc<SharedState>,
    db: &SqlitePool,
) -> Result<(), String> {
    use instant_acme::{ChallengeType, Identifier, NewOrder};

    let credentials =
        mellona_db::dao::dns_providers_dao::get_decrypted_credentials(db, dns_provider_id)
            .await
            .map_err(|e| format!("获取 DNS Provider 凭证失败: {}", e))?
            .ok_or_else(|| "DNS Provider 不存在".to_string())?;

    let provider_info = mellona_db::dao::dns_providers_dao::get_by_id(db, dns_provider_id)
        .await
        .map_err(|e| format!("获取 DNS Provider 失败: {}", e))?
        .ok_or_else(|| "DNS Provider 不存在".to_string())?;

    let dns_provider = mellona_core::create_provider(&provider_info.provider, &credentials)?;

    let ca = shared
        .get_setting("acme_ca")
        .unwrap_or_else(|| "letsencrypt".to_string());
    let ca_url = crate::account::resolve_ca_url(&ca);

    let account = crate::account::get_or_create_account(email, ca_url, db).await?;

    let identifiers = vec![Identifier::Dns(domain.to_string())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| format!("下单失败: {}", e))?;

    let mut txt_records_to_clean: Vec<(String, String)> = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.map_err(|e| format!("获取授权失败: {}", e))?;

        if authz.status != instant_acme::AuthorizationStatus::Pending {
            continue;
        }

        let mut challenge = authz
            .challenge(ChallengeType::Dns01)
            .ok_or("没有 DNS-01 challenge")?;

        let key_auth = challenge.key_authorization().as_str().to_string();
        let dns_value = sha256_base64url(&key_auth);

        dns_provider.set_txt_record(domain, &dns_value).await?;
        txt_records_to_clean.push((domain.to_string(), dns_value.clone()));

        if let Err(e) = mellona_db::dao::pending_dns_challenges_dao::insert(
            db,
            domain,
            &dns_value,
            dns_provider_id,
        )
        .await
        {
            tracing::warn!(domain, "DNS 挑战记录写入数据库失败: {}", e);
        }

        tracing::info!(domain = domain, "DNS-01 TXT 记录已设置");

        let dns_propagation_delay: u64 = shared
            .get_setting("dns_propagation_delay")
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);
        tracing::debug!(
            domain = domain,
            seconds = dns_propagation_delay,
            "等待 DNS 传播"
        );
        tokio::time::sleep(std::time::Duration::from_secs(dns_propagation_delay)).await;

        challenge
            .set_ready()
            .await
            .map_err(|e| format!("设置 challenge 失败: {}", e))?;
    }

    let status = order
        .poll_ready(&instant_acme::RetryPolicy::default())
        .await
        .map_err(|e| format!("等待验证失败: {}", e))?;

    for (fqdn, value) in &txt_records_to_clean {
        if let Err(e) = dns_provider.remove_txt_record(fqdn, value).await {
            tracing::warn!(fqdn = fqdn, "DNS-01 清理 TXT 记录失败: {}", e);
        }
        if let Err(e) =
            mellona_db::dao::pending_dns_challenges_dao::delete_by_domain_and_value(db, fqdn, value)
                .await
        {
            tracing::warn!(fqdn, "DNS 挑战记录删除失败: {}", e);
        }
    }

    if status != instant_acme::OrderStatus::Ready {
        return Err(format!("DNS-01 验证失败，订单状态: {:?}", status));
    }

    let private_key_pem = order
        .finalize()
        .await
        .map_err(|e| format!("finalize 失败: {}", e))?;

    let cert_chain_pem = order
        .poll_certificate(&instant_acme::RetryPolicy::default())
        .await
        .map_err(|e| format!("获取证书失败: {}", e))?;

    save_cert(
        domain,
        shared,
        db,
        &cert_chain_pem,
        &private_key_pem,
        "dns-01",
        Some(dns_provider_id),
    )
    .await
}

async fn save_cert(
    domain: &str,
    shared: &std::sync::Arc<SharedState>,
    db: &SqlitePool,
    cert_chain_pem: &str,
    private_key_pem: &str,
    challenge_type: &str,
    dns_provider_id: Option<i64>,
) -> Result<(), String> {
    if domain.contains('/') || domain.contains('\\') || domain.contains("..") {
        return Err(format!("域名包含非法路径字符: {}", domain));
    }
    let cert_dir = std::path::Path::new("/etc/certs/acme").join(domain);
    std::fs::create_dir_all(&cert_dir).map_err(|e| format!("创建目录失败: {}", e))?;

    let cert_path = cert_dir
        .join("fullchain.pem")
        .to_str()
        .unwrap_or_default()
        .to_string();
    let key_path = cert_dir
        .join("privkey.pem")
        .to_str()
        .unwrap_or_default()
        .to_string();

    std::fs::write(&cert_path, cert_chain_pem.as_bytes())
        .map_err(|e| format!("写入证书失败: {}", e))?;
    std::fs::write(&key_path, private_key_pem.as_bytes())
        .map_err(|e| format!("写入私钥失败: {}", e))?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("设置私钥文件权限失败: {}", e))?;

    tracing::debug!("证书已保存: {}", cert_path);

    let (leaf, chain, key) = SharedState::load_cert(&cert_path, &key_path)
        .map_err(|e| format!("加载证书失败: {}", e))?;
    shared
        .certs
        .insert(domain.to_string(), (leaf.clone(), chain, key));

    // 从证书中提取到期时间和元数据
    let meta =
        SharedState::extract_cert_meta(&leaf).map_err(|e| format!("提取证书元数据失败: {}", e))?;

    if let Some(mut entry) = shared.routes.get_mut(domain) {
        entry.ssl_enabled = true;
        entry.cert_path = Some(cert_path.clone());
        entry.key_path = Some(key_path.clone());
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = mellona_db::dao::routes_dao::update(db, domain, &updated).await {
            tracing::warn!(domain = domain, "路由 SSL 状态持久化失败: {}", e);
        }
    }

    // 查找已有证书记录以获取 id
    let existing = mellona_db::dao::certs_dao::get_by_domain(db, domain)
        .await
        .ok()
        .flatten();
    let cert_id = existing.as_ref().map(|e| e.id).unwrap_or(0);

    let cert_entry = mellona_core::types::CertEntry {
        id: cert_id,
        domain: domain.to_string(),
        cert_path,
        key_path,
        expires_at: meta.expires_at,
        issuer: meta.issuer,
        fingerprint: meta.fingerprint,
        auto_renew: existing.as_ref().map(|e| e.auto_renew).unwrap_or(true),
        renew_before_days: existing.as_ref().map(|e| e.renew_before_days).unwrap_or(0),
        created_at: existing.as_ref().and_then(|e| e.created_at.clone()),
        challenge_type: challenge_type.to_string(),
        dns_provider_id,
        revoked: false,
    };
    let cert_id = mellona_db::dao::certs_dao::upsert(db, &cert_entry)
        .await
        .map_err(|e| format!("证书记录持久化失败: {}", e))?;

    // 更新路由的 ssl_cert_id
    if let Some(mut entry) = shared.routes.get_mut(domain) {
        entry.ssl_cert_id = Some(cert_id);
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = mellona_db::dao::routes_dao::update(db, domain, &updated).await {
            tracing::warn!(domain = domain, "路由 ssl_cert_id 持久化失败: {}", e);
        }
    }

    Ok(())
}

fn sha256_base64url(input: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(result)
}

pub async fn cleanup_pending_dns_challenges(db: &SqlitePool) {
    let pending = match mellona_db::dao::pending_dns_challenges_dao::list_all(db).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("获取残留 DNS 挑战记录失败: {}", e);
            return;
        }
    };

    if pending.is_empty() {
        return;
    }

    tracing::debug!("发现 {} 条残留 DNS-01 TXT 记录，开始清理", pending.len());

    for challenge in &pending {
        let credentials = match mellona_db::dao::dns_providers_dao::get_decrypted_credentials(
            db,
            challenge.dns_provider_id,
        )
        .await
        {
            Ok(Some(c)) => c,
            Ok(None) => {
                tracing::warn!(domain = %challenge.domain, "DNS Provider 不存在，跳过清理");
                if let Err(e) =
                    mellona_db::dao::pending_dns_challenges_dao::delete_by_id(db, challenge.id)
                        .await
                {
                    tracing::warn!(id = challenge.id, "DNS 挑战记录删除失败: {}", e);
                }
                continue;
            }
            Err(e) => {
                tracing::warn!(domain = %challenge.domain, "获取凭证失败: {}，跳过清理", e);
                continue;
            }
        };

        let provider_info = match mellona_db::dao::dns_providers_dao::get_by_id(
            db,
            challenge.dns_provider_id,
        )
        .await
        {
            Ok(Some(p)) => p,
            _ => {
                if let Err(e) =
                    mellona_db::dao::pending_dns_challenges_dao::delete_by_id(db, challenge.id)
                        .await
                {
                    tracing::warn!(id = challenge.id, "DNS 挑战记录删除失败: {}", e);
                }
                continue;
            }
        };

        match mellona_core::create_provider(&provider_info.provider, &credentials) {
            Ok(dns_provider) => {
                match dns_provider
                    .remove_txt_record(&challenge.domain, &challenge.dns_value)
                    .await
                {
                    Ok(_) => {
                        tracing::debug!(domain = %challenge.domain, "已清理残留 TXT 记录");
                    }
                    Err(e) => {
                        tracing::warn!(domain = %challenge.domain, "清理残留 TXT 记录失败: {}", e);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(domain = %challenge.domain, "创建 DNS Provider 失败: {}，跳过清理", e);
            }
        }

        if let Err(e) =
            mellona_db::dao::pending_dns_challenges_dao::delete_by_id(db, challenge.id).await
        {
            tracing::warn!(id = challenge.id, "DNS 挑战记录删除失败: {}", e);
        }
    }

    tracing::debug!("残留 DNS-01 TXT 记录清理完成");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_base64url_known_value() {
        // 空字符串的 SHA-256 base64url-no-pad 编码
        let result = sha256_base64url("");
        assert_eq!(result, "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
    }

    #[test]
    fn test_sha256_base64url_hello() {
        // "hello" 的 SHA-256 base64url
        let result = sha256_base64url("hello");
        assert_eq!(result, "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ");
    }

    #[test]
    fn test_sha256_base64url_deterministic() {
        // 相同输入产生相同输出
        let a = sha256_base64url("test-key-authorization");
        let b = sha256_base64url("test-key-authorization");
        assert_eq!(a, b);
    }

    #[test]
    fn test_sha256_base64url_no_padding() {
        // base64url-no-pad 不应包含 = 填充
        let result = sha256_base64url("some input that might cause padding");
        assert!(!result.contains('='), "不应包含 base64 填充字符");
    }

    #[test]
    fn test_sha256_base64url_different_inputs() {
        // 不同输入产生不同输出
        let a = sha256_base64url("input_a");
        let b = sha256_base64url("input_b");
        assert_ne!(a, b);
    }
}
