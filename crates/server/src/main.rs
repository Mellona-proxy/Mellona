#![allow(clippy::collapsible_if)]

use anyhow::{Context, Result};
use mellona_api::AppState;
use mellona_core::{AppConfig, SharedState};
use mellona_db::dao;
use mellona_stream::StreamManager;

mod docker_discovery;
mod notification_worker;
use std::sync::Arc;

/// CLI 子命令：重置管理员密码
/// 用法：mellona reset-password [新密码]
/// - 不带参数：交互式输入
/// - 带参数：直接设置（适合脚本/Docker exec）
async fn reset_password(db_path: &str, new_password: Option<&str>) -> Result<()> {
    let pool = mellona_db::init_pool(db_path)
        .await
        .context("数据库初始化失败")?;

    let password = match new_password {
        Some(p) => {
            if p.len() < 8 {
                eprintln!("错误：密码至少8位");
                std::process::exit(1);
            }
            p.to_string()
        }
        None => {
            // 交互式输入
            eprint!("请输入新密码（至少8位）: ");
            let mut input = String::new();
            std::io::stdin()
                .read_line(&mut input)
                .context("读取输入失败")?;
            let password = input.trim().to_string();
            if password.len() < 8 {
                eprintln!("错误：密码至少8位");
                std::process::exit(1);
            }
            eprint!("确认新密码: ");
            let mut confirm = String::new();
            std::io::stdin()
                .read_line(&mut confirm)
                .context("读取输入失败")?;
            if password != confirm.trim() {
                eprintln!("错误：两次输入的密码不一致");
                std::process::exit(1);
            }
            password
        }
    };

    let hashed = bcrypt::hash(&password, bcrypt::DEFAULT_COST)
        .map_err(|e| anyhow::anyhow!("密码哈希失败: {}", e))?;

    dao::settings_dao::set(&pool, "password_hash", &hashed)
        .await
        .context("密码保存失败")?;

    // 重置 token_version 使旧 token 失效
    // 直接在 settings 中设置 token_version 为当前时间戳，确保旧 token 失效
    let new_ver = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    dao::settings_dao::set(&pool, "token_version", &new_ver.to_string())
        .await
        .context("token_version 更新失败")?;

    eprintln!("密码重置成功！旧登录凭证已失效，请使用新密码登录。");
    Ok(())
}

fn init_tracing(config: &AppConfig) {
    let base_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&config.log_level));

    let env_filter = base_filter
        .add_directive("pingora_core::server=warn".parse().unwrap())
        .add_directive("pingora_core::services::listening=warn".parse().unwrap())
        .add_directive(
            "pingora_core::server::bootstrap_services=warn"
                .parse()
                .unwrap(),
        )
        .add_directive("pingora_core::protocols::tls=debug".parse().unwrap());

    let time_offset = time::UtcOffset::from_hms(8, 0, 0).unwrap_or(time::UtcOffset::UTC);

    if config.log_json {
        let timer =
            time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .with_timer(tracing_subscriber::fmt::time::OffsetTime::new(
                time_offset,
                timer,
            ))
            .with_target(true)
            .with_file(false)
            .with_line_number(false)
            .init();
    } else {
        let timer =
            time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_timer(tracing_subscriber::fmt::time::OffsetTime::new(
                time_offset,
                timer,
            ))
            .with_target(true)
            .compact()
            .init();
    }

    tracing_log::LogTracer::init().ok();
}

async fn warmup_routes(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    match dao::routes_dao::list_all(pool).await {
        Ok(routes) => {
            let count = routes.len();
            for route in &routes {
                shared.routes.insert(route.domain.clone(), route.clone());
                // 同步缓存策略
                let policy_key = mellona_core::cache::make_policy_key(&route.domain, "");
                let cache_config = mellona_core::cache::CacheConfig {
                    enabled: route.cache_assets,
                    ttl_seconds: if route.cache_ttl_seconds > 0 {
                        route.cache_ttl_seconds
                    } else {
                        86400
                    },
                    path_prefixes: route.cache_path_prefixes.clone(),
                    route_path_prefix: String::new(),
                };
                shared.cache_policies.insert(policy_key, cache_config);
                // 恢复金丝雀权重（重启后 canary_status=running 的路由需要恢复渐进权重）
                if route.canary_enabled && route.canary_status == "running" {
                    shared.canary_weights.insert(
                        route.domain.clone(),
                        mellona_core::load_balance::GradualWeight::new(
                            route.canary_start_percent as f64 / 100.0,
                            route.canary_end_percent as f64 / 100.0,
                            route.canary_duration_secs,
                        ),
                    );
                    tracing::info!(domain = %route.domain, "恢复金丝雀渐进权重");
                }
            }
            count
        }
        Err(e) => {
            tracing::warn!(error = %e, "路由规则预热失败，降级启动");
            0
        }
    }
}

async fn warmup_streams(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    match dao::streams_dao::list_all(pool).await {
        Ok(streams) => {
            let count = streams.len();
            for stream in streams {
                shared.streams.insert(stream.name.clone(), stream);
            }
            count
        }
        Err(e) => {
            tracing::warn!(error = %e, "Stream 规则预热失败，降级启动");
            0
        }
    }
}

async fn warmup_certs(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    match dao::certs_dao::list_all(pool).await {
        Ok(certs) => {
            let mut loaded = 0;
            let mut expired = 0;
            for cert in &certs {
                match SharedState::load_cert(&cert.cert_path, &cert.key_path) {
                    Ok((leaf, chain, key)) => {
                        // 检查证书是否已过期
                        if let Ok(threshold) = openssl::asn1::Asn1Time::days_from_now(0) {
                            if leaf.not_after() < threshold.as_ref() {
                                tracing::warn!(
                                    domain = %cert.domain,
                                    not_after = %leaf.not_after(),
                                    "证书已过期，跳过加载"
                                );
                                expired += 1;
                                continue;
                            }
                        }
                        shared.certs.insert(cert.domain.clone(), (leaf, chain, key));
                        loaded += 1;
                    }
                    Err(e) => {
                        tracing::warn!(
                            domain = %cert.domain,
                            error = %e,
                            "证书加载失败，跳过"
                        );
                    }
                }
            }
            if expired > 0 {
                tracing::debug!(expired = expired, "跳过已过期证书");
            }
            loaded
        }
        Err(e) => {
            tracing::warn!(error = %e, "证书预热失败，降级启动");
            0
        }
    }
}

async fn warmup_settings(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    for key in &[
        "acme_email",
        "acme_ca",
        "default_site_type",
        "default_site_value",
        "trusted_proxies",
        "dns_propagation_delay",
        "cors_origins",
    ] {
        match dao::settings_dao::get(pool, key).await {
            Ok(value) => {
                shared.set_setting(key, &value);
            }
            Err(e) => {
                tracing::warn!(key = key, error = %e, "设置项加载失败");
            }
        }
    }

    // 从数据库加载 token_version（CLI reset-password 写入的值）
    if let Ok(ver_str) = dao::settings_dao::get(pool, "token_version").await
        && let Ok(ver) = ver_str.parse::<u64>()
        && ver
            > shared
                .token_version
                .load(std::sync::atomic::Ordering::Relaxed)
    {
        shared
            .token_version
            .store(ver, std::sync::atomic::Ordering::Relaxed);
        tracing::debug!(ver, "token_version 从数据库恢复");
    }

    shared.settings_cache.len()
}

async fn warmup_rule_groups(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    let all_bindings = match dao::rule_groups_dao::list_all_route_groups(pool).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "规则组绑定预热失败");
            return 0;
        }
    };

    if all_bindings.is_empty() {
        return 0;
    }

    let groups = match dao::rule_groups_dao::list_groups(pool).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(error = %e, "规则组列表预热失败");
            return 0;
        }
    };

    let ip_rules = dao::access_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();

    let ba_rules = dao::basic_auth_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();

    let rl_rules = dao::rate_limit_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();

    let mut count = 0;
    for group in &groups {
        if !group.enabled {
            continue;
        }
        let gid = group.id.unwrap_or(0);
        let items = match dao::rule_groups_dao::list_group_items(pool, gid).await {
            Ok(i) => i,
            Err(_) => continue,
        };
        if items.is_empty() {
            continue;
        }

        let ip_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "ip_access")
            .map(|i| i.rule_id)
            .collect();
        let ba_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "basic_auth")
            .map(|i| i.rule_id)
            .collect();
        let rl_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "rate_limit")
            .map(|i| i.rule_id)
            .collect();

        let filtered_ip: Vec<_> = ip_rules
            .iter()
            .filter(|r| r.id.is_some_and(|id| ip_item_ids.contains(&id)))
            .cloned()
            .collect();
        let filtered_ba: Vec<_> = ba_rules
            .iter()
            .filter(|r| r.id.is_some_and(|id| ba_item_ids.contains(&id)))
            .cloned()
            .collect();
        let filtered_rl: Vec<_> = rl_rules
            .iter()
            .filter(|r| r.id.is_some_and(|id| rl_item_ids.contains(&id)))
            .cloned()
            .collect();

        if let Ok(checker) = mellona_core::RuleGroupChecker::new(
            group,
            &items,
            &filtered_ip,
            &filtered_ba,
            &filtered_rl,
            Some(shared.mmdb_state.clone()),
        ) && checker.has_any_rule()
        {
            shared.rule_group_checkers.insert(gid, Arc::new(checker));
            count += 1;
        }
    }

    let mut by_domain: std::collections::HashMap<String, Vec<i64>> =
        std::collections::HashMap::new();
    for binding in &all_bindings {
        by_domain
            .entry(binding.domain.clone())
            .or_default()
            .push(binding.group_id);
    }
    for (domain, group_ids) in by_domain {
        shared.domain_rule_groups.insert(domain, group_ids);
    }

    count
}

async fn warmup_route_acl_rules(shared: &Arc<SharedState>, pool: &mellona_db::SqlitePool) -> usize {
    let all_bindings = match dao::route_acl_rules_dao::list_all(pool).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "路由ACL规则绑定预热失败");
            return 0;
        }
    };

    if all_bindings.is_empty() {
        return 0;
    }

    let ip_rules = dao::access_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();
    let ba_rules = dao::basic_auth_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();
    let rl_rules = dao::rate_limit_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();

    let mut by_domain: std::collections::HashMap<String, Vec<mellona_core::RouteAclRule>> =
        std::collections::HashMap::new();
    for binding in all_bindings {
        by_domain
            .entry(binding.domain.clone())
            .or_default()
            .push(binding);
    }

    let mut count = 0;
    for (domain, bindings) in by_domain {
        let mut checkers: Vec<Arc<mellona_core::SingleRuleChecker>> = Vec::new();

        for binding in &bindings {
            let deny_action = mellona_core::AccessDenyAction::parse_name(&binding.deny_action);

            match binding.rule_type.as_str() {
                "ip_access" => {
                    if let Some(rule) = ip_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                        && let Ok(checker) =
                            mellona_core::SingleRuleChecker::from_ip_rule(rule, deny_action)
                    {
                        checkers.push(Arc::new(checker));
                    }
                }
                "basic_auth" => {
                    if let Some(rule) = ba_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                    {
                        let checker = mellona_core::SingleRuleChecker::from_basic_auth_rule(
                            rule,
                            deny_action,
                        );
                        checkers.push(Arc::new(checker));
                    }
                }
                "rate_limit" => {
                    if let Some(rule) = rl_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                    {
                        let checker = mellona_core::SingleRuleChecker::from_rate_limit_rule(
                            rule,
                            deny_action,
                        );
                        checkers.push(Arc::new(checker));
                    }
                }
                _ => {}
            }
        }

        if !checkers.is_empty() {
            shared.domain_acl_rules.insert(domain, checkers);
            count += 1;
        }
    }

    count
}

async fn warmup_location_acl_rules(
    shared: &Arc<SharedState>,
    pool: &mellona_db::SqlitePool,
) -> usize {
    // 加载所有 location 规则，按域名分组
    let location_map = match dao::location_rules_dao::list_all_grouped(pool).await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, "Location 规则预热失败");
            return 0;
        }
    };

    if location_map.is_empty() {
        return 0;
    }

    // 收集所有 location id
    let all_location_ids: Vec<i64> = location_map
        .values()
        .flat_map(|locs| locs.iter().map(|l| l.id))
        .collect();

    // 批量加载 location ACL 绑定
    let acl_map =
        match dao::location_acl_rules_dao::list_by_locations(pool, &all_location_ids).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "Location ACL 规则预热失败");
                return 0;
            }
        };

    // 批量加载 location 规则组绑定
    let group_map =
        dao::location_acl_rules_dao::list_location_groups_batch(pool, &all_location_ids)
            .await
            .unwrap_or_default();

    let ip_rules = dao::access_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();
    let ba_rules = dao::basic_auth_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();
    let rl_rules = dao::rate_limit_rules_dao::list_all(pool)
        .await
        .unwrap_or_default();

    let mut count = 0;
    for (domain, mut locations) in location_map {
        for loc in &mut locations {
            if let Some(acl_rules) = acl_map.get(&loc.id) {
                if !acl_rules.is_empty() {
                    loc.acl_overrides = Some(acl_rules.clone());

                    let mut checkers: Vec<Arc<mellona_core::SingleRuleChecker>> = Vec::new();
                    for binding in acl_rules {
                        let deny_action =
                            mellona_core::AccessDenyAction::parse_name(&binding.deny_action);
                        match binding.rule_type.as_str() {
                            "ip_access" => {
                                if let Some(rule) =
                                    ip_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                    && rule.enabled
                                {
                                    if rule.source == "geoip" {
                                        let checker =
                                            mellona_core::SingleRuleChecker::from_geoip_rule(
                                                rule,
                                                deny_action,
                                                shared.mmdb_state.clone(),
                                            );
                                        checkers.push(Arc::new(checker));
                                    } else if let Ok(checker) =
                                        mellona_core::SingleRuleChecker::from_ip_rule(
                                            rule,
                                            deny_action,
                                        )
                                    {
                                        checkers.push(Arc::new(checker));
                                    }
                                }
                            }
                            "basic_auth" => {
                                if let Some(rule) =
                                    ba_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                    && rule.enabled
                                {
                                    let checker =
                                        mellona_core::SingleRuleChecker::from_basic_auth_rule(
                                            rule,
                                            deny_action,
                                        );
                                    checkers.push(Arc::new(checker));
                                }
                            }
                            "rate_limit" => {
                                if let Some(rule) =
                                    rl_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                    && rule.enabled
                                {
                                    let checker =
                                        mellona_core::SingleRuleChecker::from_rate_limit_rule(
                                            rule,
                                            deny_action,
                                        );
                                    checkers.push(Arc::new(checker));
                                }
                            }
                            _ => {}
                        }
                    }

                    if !checkers.is_empty() {
                        shared.location_acl_checkers.insert(loc.id, checkers);
                    }
                }
            }

            // 填充 group_overrides
            if let Some(group_ids) = group_map.get(&loc.id) {
                if !group_ids.is_empty() {
                    loc.group_overrides = Some(group_ids.clone());
                }
            }
        }

        // 更新 routes 中的 locations（含 acl_overrides）
        if let Some(mut route) = shared.routes.get_mut(&domain) {
            route.locations = locations;
        }
        count += 1;
    }

    count
}

async fn init_aes_key(pool: &mellona_db::SqlitePool) {
    // 1. 环境变量优先级最高（用于升级场景：旧版本密钥丢失时通过环境变量传入）
    if let Ok(key_hex) = std::env::var("MELLONA_AES_KEY") {
        if let Ok(key_bytes) = mellona_core::crypto::hex_decode_key(&key_hex)
            && key_bytes.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);
            mellona_core::crypto::init_aes_key(key);
            match mellona_db::dao::settings_dao::set(pool, "aes_key_hex", &key_hex).await {
                Ok(()) => tracing::debug!("AES 密钥已从环境变量加载并持久化"),
                Err(e) => tracing::error!(error = %e, "AES 密钥持久化失败"),
            }
            migrate_encrypted_credentials(pool).await;
            return;
        }
        tracing::warn!("MELLONA_AES_KEY 格式无效，将从数据库加载或生成新密钥");
    }

    // 2. 尝试从数据库加载
    let existing = mellona_db::dao::settings_dao::get(pool, "aes_key_hex")
        .await
        .unwrap_or_default();

    if !existing.is_empty() {
        if let Ok(key_bytes) = mellona_core::crypto::hex_decode_key(&existing)
            && key_bytes.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);
            mellona_core::crypto::init_aes_key(key);
            // 验证：尝试解密一条已有数据
            let verify_ok = mellona_db::dao::dns_providers_dao::list_credentials(pool)
                .await
                .ok()
                .and_then(|rows| rows.into_iter().next())
                .map(|(_, enc)| {
                    mellona_core::EncryptedCredential::from_stored(&enc)
                        .and_then(|c| c.decrypt())
                        .is_ok()
                })
                .unwrap_or(true); // 没有数据时视为验证通过

            if verify_ok {
                tracing::debug!("AES 密钥从数据库加载，解密验证通过");
            } else {
                tracing::error!("AES 密钥解密验证失败，数据库中的密钥与加密数据不匹配");
                tracing::error!("请设置 MELLONA_AES_KEY 为正确的旧密钥后重启，系统将自动迁移数据");
            }
            return;
        }
        tracing::error!("数据库中的 AES 密钥格式无效，请设置环境变量 MELLONA_AES_KEY");
        return;
    }

    // 3. 数据库中没有密钥，检查是否已有加密数据（升级场景）
    let has_dns_providers = mellona_db::dao::dns_providers_dao::has_any(pool)
        .await
        .unwrap_or(false);
    let has_acme_data = mellona_db::dao::acme_accounts_dao::has_any_with_credentials(pool)
        .await
        .unwrap_or(false);

    if has_dns_providers || has_acme_data {
        tracing::error!("检测到已有加密数据，但数据库中没有 AES 密钥");
        tracing::error!("请设置 MELLONA_AES_KEY 为旧版本使用的密钥后重启，系统将自动迁移数据");
        generate_and_persist_key(pool, "已生成新 AES 密钥，旧加密数据将无法解密", true).await;
        return;
    }

    // 4. 全新安装，生成新密钥并保存到数据库
    generate_and_persist_key(pool, "AES 密钥已生成并保存到数据库", false).await;
}

/// 生成新 AES 密钥并持久化到数据库
async fn generate_and_persist_key(pool: &mellona_db::SqlitePool, success_msg: &str, is_warn: bool) {
    let key = mellona_core::crypto::get_or_create_aes_key();
    let key_hex = mellona_core::crypto::hex_encode_key(&key);
    match mellona_db::dao::settings_dao::set(pool, "aes_key_hex", &key_hex).await {
        Ok(()) => {
            if is_warn {
                tracing::warn!("{}", success_msg);
            } else {
                tracing::debug!("{}", success_msg);
            }
        }
        Err(e) => tracing::error!(error = %e, "AES 密钥保存失败"),
    }
}

/// 密钥迁移：将所有旧格式凭证统一升级为 ENC:v1: 格式
///
/// 覆盖：DNS Provider、ACME 账户、通知渠道（webhook secret / smtp password）、GeoIP（license key / account id）
async fn migrate_encrypted_credentials(pool: &mellona_db::SqlitePool) {
    use mellona_core::EncryptedCredential;

    let mut total_migrated = 0u32;
    let mut total_failed = 0u32;

    // ── DNS Provider 凭证 ──
    let dns_rows = mellona_db::dao::dns_providers_dao::list_credentials(pool)
        .await
        .unwrap_or_default();
    for (id, credentials) in &dns_rows {
        if credentials.is_empty() {
            continue;
        }
        match EncryptedCredential::from_stored(credentials) {
            Ok(cred) => {
                let new_stored = cred.to_stored();
                if new_stored != *credentials {
                    if let Err(e) = mellona_db::dao::dns_providers_dao::update_credentials(
                        pool, *id, new_stored,
                    )
                    .await
                    {
                        tracing::debug!(id, "DNS Provider 凭证迁移失败: {}", e);
                        total_failed += 1;
                    } else {
                        total_migrated += 1;
                    }
                }
            }
            Err(e) => {
                tracing::debug!(id, "DNS Provider 凭证迁移失败: {}", e);
                total_failed += 1;
            }
        }
    }

    // ── ACME 账户凭证 ──
    let acme_rows = mellona_db::dao::acme_accounts_dao::list_all_credentials(pool)
        .await
        .unwrap_or_default();
    for (id, email, credentials) in &acme_rows {
        if credentials.is_empty() {
            continue;
        }
        match EncryptedCredential::from_stored(credentials) {
            Ok(cred) => {
                let new_stored = cred.to_stored();
                if new_stored != *credentials {
                    if let Err(e) = mellona_db::dao::acme_accounts_dao::update_credentials(
                        pool, *id, new_stored,
                    )
                    .await
                    {
                        tracing::debug!(id, email, "ACME 凭证迁移失败: {}", e);
                        total_failed += 1;
                    } else {
                        total_migrated += 1;
                    }
                }
            }
            Err(e) => {
                tracing::debug!(id, email, "ACME 凭证迁移失败: {}", e);
                total_failed += 1;
            }
        }
    }

    // ── 通知渠道凭证（webhook secret / smtp password）──
    let channels = mellona_db::dao::notifications_dao::list_channels(pool)
        .await
        .unwrap_or_default();
    for ch in &channels {
        let mut parsed: serde_json::Value = match serde_json::from_str(&ch.config) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let mut changed = false;

        // webhook secret
        if let Some(secret) = parsed.get("secret").and_then(|v| v.as_str()) {
            if !secret.is_empty() && EncryptedCredential::is_encrypted(secret) {
                if let Ok(cred) = EncryptedCredential::from_stored(secret) {
                    let new_stored = cred.to_stored();
                    if new_stored != secret {
                        parsed["secret"] = serde_json::Value::String(new_stored.to_string());
                        changed = true;
                    }
                }
            }
        }

        // smtp password
        if let Some(password) = parsed.get("smtp_password").and_then(|v| v.as_str()) {
            if !password.is_empty() && EncryptedCredential::is_encrypted(password) {
                if let Ok(cred) = EncryptedCredential::from_stored(password) {
                    let new_stored = cred.to_stored();
                    if new_stored != password {
                        parsed["smtp_password"] = serde_json::Value::String(new_stored.to_string());
                        changed = true;
                    }
                }
            }
        }

        if changed {
            if let Ok(new_config) = serde_json::to_string(&parsed) {
                if let Err(e) = mellona_db::dao::notifications_dao::update_channel_config(
                    pool,
                    ch.id,
                    &new_config,
                )
                .await
                {
                    tracing::debug!(id = ch.id, "通知渠道凭证迁移失败: {}", e);
                    total_failed += 1;
                } else {
                    total_migrated += 1;
                }
            }
        }
    }

    // ── GeoIP 凭证（license key / account id）──
    let geoip_keys = ["maxmind_license_key", "maxmind_account_id"];
    for key_name in &geoip_keys {
        if let Ok(stored) = mellona_db::dao::settings_dao::get(pool, key_name).await {
            if stored.is_empty() {
                continue;
            }
            if EncryptedCredential::is_encrypted(&stored) {
                if let Ok(cred) = EncryptedCredential::from_stored(&stored) {
                    let new_stored = cred.to_stored();
                    if new_stored != stored {
                        if let Err(e) =
                            mellona_db::dao::settings_dao::set(pool, key_name, new_stored).await
                        {
                            tracing::debug!(key = key_name, error = %e, "GeoIP 凭证迁移失败");
                            total_failed += 1;
                        } else {
                            total_migrated += 1;
                        }
                    }
                }
            } else {
                // 旧格式：裸 base64，升级为 ENC:v1:
                if let Ok(cred) = EncryptedCredential::from_stored(&stored) {
                    let new_stored = cred.to_stored();
                    if new_stored != stored {
                        if let Err(e) =
                            mellona_db::dao::settings_dao::set(pool, key_name, new_stored).await
                        {
                            tracing::debug!(key = key_name, error = %e, "GeoIP 凭证迁移失败");
                            total_failed += 1;
                        } else {
                            total_migrated += 1;
                        }
                    }
                }
            }
        }
    }

    if total_migrated > 0 || total_failed > 0 {
        tracing::info!(
            migrated = total_migrated,
            failed = total_failed,
            "凭证格式迁移完成"
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // 安装 rustls CryptoProvider（lettre/reqwest/instant-acme 等依赖 rustls 需要）
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // 解析 CLI 子命令
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        match args[1].as_str() {
            "reset-password" => {
                let config = AppConfig::load();
                let db_path = config.db_path.to_str().unwrap_or("mellona.db");
                let new_password = args.get(2).map(|s| s.as_str());
                return reset_password(db_path, new_password).await;
            }
            other => {
                eprintln!("未知子命令: {}", other);
                eprintln!("用法:");
                eprintln!("  mellona                    启动服务");
                eprintln!("  mellona reset-password     交互式重置密码");
                eprintln!("  mellona reset-password <新密码>  直接重置密码");
                std::process::exit(1);
            }
        }
    }

    let mut config = AppConfig::load();
    init_tracing(&config);

    tracing::info!("Mellona 启动中");

    let pool = mellona_db::init_pool(config.db_path.to_str().unwrap_or("mellona.db"))
        .await
        .context("数据库初始化失败")?;

    // 从数据库读取 api_port 设置，覆盖环境变量默认值
    // 优先级：数据库设置 > 环境变量 > 默认值 9000
    {
        let env_api_addr = std::env::var("MELLONA_API_ADDR").ok();
        let db_api_port = mellona_db::dao::settings_dao::get(&pool, "api_port")
            .await
            .ok()
            .filter(|v| !v.is_empty());
        match (&env_api_addr, &db_api_port) {
            (Some(_env_addr), Some(db_port)) => {
                // 两者都存在：数据库设置优先（用户在设置中修改的）
                let db_port_val: u16 = db_port.parse().unwrap_or(9000);
                config.api_listen_addr = format!(":::{}", db_port_val);
                tracing::info!(db_port = db_port_val, "管理端口：使用数据库设置");
            }
            (None, Some(db_port)) => {
                let db_port_val: u16 = db_port.parse().unwrap_or(9000);
                config.api_listen_addr = format!(":::{}", db_port_val);
                tracing::info!(db_port = db_port_val, "管理端口：使用数据库设置");
            }
            _ => {
                // 只有环境变量或都没有，保持 config 原值（已从 env 加载）
            }
        }
    }

    let shared = Arc::new(SharedState::new(config));

    init_aes_key(&pool).await;

    let routes_count = warmup_routes(&shared, &pool).await;
    let streams_count = warmup_streams(&shared, &pool).await;
    let certs_count = warmup_certs(&shared, &pool).await;
    let settings_count = warmup_settings(&shared, &pool).await;
    let rule_group_count = warmup_rule_groups(&shared, &pool).await;
    let route_acl_count = warmup_route_acl_rules(&shared, &pool).await;
    let location_acl_count = warmup_location_acl_rules(&shared, &pool).await;

    tracing::info!(
        routes = routes_count,
        streams = streams_count,
        certs = certs_count,
        settings = settings_count,
        rule_groups = rule_group_count,
        acl_rules = route_acl_count,
        location_acl_rules = location_acl_count,
        "数据预热完成"
    );

    let stream_manager = Arc::new(StreamManager::new(shared.clone()));
    stream_manager.start().await;

    let cancel = shared.shutdown.clone();

    mellona_acme::start_renewal_task(shared.clone(), pool.clone(), cancel.clone());

    mellona_acme::cleanup_pending_dns_challenges(&pool).await;

    mellona_ddns::start_ddns_task(pool.clone(), shared.event_bus.clone(), cancel.clone());

    // 启动通知 Worker：订阅 EventBus → 审计日志 + 通知队列 → 定时发送 + 重试
    {
        let rx = shared.event_bus.subscribe();
        notification_worker::start(pool.clone(), rx);
    }

    {
        let data_dir =
            std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
        let mmdb_path = format!("{}/GeoLite2-Country.mmdb", data_dir);
        if std::path::Path::new(&mmdb_path).exists()
            && let Ok(reader) = unsafe { maxminddb::Reader::open_mmap(&mmdb_path) }
        {
            let modified = std::fs::metadata(&mmdb_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            shared
                .mmdb_state
                .store(Arc::new(Some(Arc::new(mellona_core::state::MmdbReader {
                    reader,
                    modified,
                }))));
            tracing::debug!("已加载 GeoIP 数据库: {}", mmdb_path);
        }
    }

    mellona_api::start_auto_update_task(pool.clone(), shared.mmdb_state.clone(), cancel.clone());

    mellona_api::start_metrics_flush_task(pool.clone(), shared.metrics.clone(), cancel.clone());

    // Docker 自动发现服务
    let docker_shared = shared.clone();
    let docker_pool = pool.clone();
    let docker_cancel = cancel.clone();
    tokio::spawn(async move {
        docker_discovery::start_docker_discovery(docker_shared, docker_pool, docker_cancel).await;
    });

    let proxy_pool = Arc::new(pool.clone());

    // 初始化 Prometheus recorder（不启动内置 HTTP listener，由 Axum 暴露 /metrics）
    let prometheus_handle = metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .expect("Failed to install Prometheus recorder");
    tracing::info!("Prometheus 已初始化");

    // 描述 Prometheus 指标元数据
    metrics::describe_counter!("http_requests_total", "Total number of HTTP requests");
    metrics::describe_histogram!(
        "http_request_duration_seconds",
        "HTTP request duration in seconds"
    );

    let api_state = Arc::new(AppState {
        db: pool,
        shared: shared.clone(),
        stream_manager: stream_manager.clone(),
        prometheus_handle,
    });
    let api_addr = shared.config.api_listen_addr.clone();
    let api_handle = tokio::spawn(async move {
        if let Err(e) = mellona_api::start_server(api_state, api_addr).await {
            tracing::error!("API 服务器异常退出: {}", e);
        }
    });

    let proxy_shared = shared.clone();
    let proxy_handle = std::thread::spawn(move || {
        if let Err(e) = mellona_proxy::start_proxy(proxy_shared, proxy_pool) {
            tracing::error!("Proxy 服务器异常退出: {}", e);
        }
    });

    tracing::info!(
        api = shared.config.api_listen_addr,
        http = shared.config.http_listen_addr,
        https = shared.config.https_listen_addr,
        "启动完成"
    );

    tokio::signal::ctrl_c()
        .await
        .context("无法监听 Ctrl+C 信号")?;

    tracing::info!("收到停机信号，开始优雅停机");
    cancel.cancel();

    let _ = api_handle.await;

    if let Err(e) = proxy_handle.join() {
        tracing::debug!("Proxy 线程退出: {:?}", e);
    }

    let stream_names: Vec<String> = shared
        .stream_handles
        .iter()
        .map(|e| e.key().clone())
        .collect();
    for name in stream_names {
        if let Some((_key, (cancel, handle))) = shared.stream_handles.remove(&name) {
            cancel.cancel();
            let _ = handle.await;
            tracing::debug!(name = name, "Stream 任务已退出");
        }
    }

    tracing::info!("Mellona 已停止");
    Ok(())
}
