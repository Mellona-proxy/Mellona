use axum::Json;
use axum::extract::State;
use mellona_core::acl::AccessRule;
use mellona_core::basic_auth::BasicAuthRule;
use mellona_core::rate_limit::RateLimitRule;
use mellona_core::rule_group::{
    AccessRuleGroup, AccessRuleGroupItem, RouteAclRule, RouteRuleGroup,
};
use mellona_core::types::{
    CertEntry, LocationRule, NotificationChannel, NotificationRule, RouteEntry, StreamEntry,
    validate_target_addr, validate_upstream,
};
use mellona_db::dao::location_acl_rules_dao::{LocationAclRuleExport, LocationRuleGroupExport};
use mellona_db::dao::{
    access_rules_dao, basic_auth_rules_dao, certs_dao, ddns_tasks_dao, dns_providers_dao,
    location_acl_rules_dao, location_rules_dao, notifications_dao, rate_limit_rules_dao,
    route_acl_rules_dao, routes_dao, rule_groups_dao, settings_dao, streams_dao,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::handlers::routes::validate_webhook_url;
use crate::state::AppState;

const EXPORT_VERSION: &str = "4.0";

const SENSITIVE_SETTINGS: &[&str] = &[
    "password_hash",
    "aes_key_hex",
    "maxmind_license_key",
    "maxmind_account_id",
];

const EXPORTABLE_SETTINGS: &[&str] = &[
    "acme_email",
    "acme_ca",
    "default_site_type",
    "default_site_value",
    "trusted_proxies",
];

#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct SettingItem {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ExportData {
    #[cfg_attr(feature = "swagger", schema(example = "4.0"))]
    pub version: String,
    pub routes: Vec<RouteEntry>,
    pub streams: Vec<StreamEntry>,
    pub settings: Vec<SettingItem>,
    /// Location 规则
    #[serde(default)]
    pub location_rules: Vec<LocationRule>,
    /// SNI 级 ACL 规则
    #[serde(default)]
    pub route_acl_rules: Vec<RouteAclRule>,
    /// Location 级 ACL 规则
    #[serde(default)]
    pub location_acl_rules: Vec<LocationAclRuleExport>,
    /// 访问规则（IP 黑白名单 / GeoIP）
    #[serde(default)]
    pub access_rules: Vec<AccessRule>,
    /// 规则组
    #[serde(default)]
    pub rule_groups: Vec<AccessRuleGroup>,
    /// 规则组成员
    #[serde(default)]
    pub rule_group_items: Vec<AccessRuleGroupItem>,
    /// SNI 级规则组绑定
    #[serde(default)]
    pub route_rule_groups: Vec<RouteRuleGroup>,
    /// Location 级规则组绑定
    #[serde(default)]
    pub location_rule_groups: Vec<LocationRuleGroupExport>,
    /// Basic Auth 规则
    #[serde(default)]
    pub basic_auth_rules: Vec<BasicAuthRule>,
    /// 限速规则
    #[serde(default)]
    pub rate_limit_rules: Vec<RateLimitRule>,
    /// 证书记录
    #[serde(default)]
    pub certs: Vec<CertEntry>,
    /// DNS 提供商
    #[serde(default)]
    pub dns_providers: Vec<DnsProviderExport>,
    /// DDNS 任务
    #[serde(default)]
    pub ddns_tasks: Vec<DdnsTaskExport>,
    /// 通知渠道
    #[serde(default)]
    pub notification_channels: Vec<NotificationChannel>,
    /// 通知规则
    #[serde(default)]
    pub notification_rules: Vec<NotificationRule>,
}

/// DNS 提供商导出项（脱敏 credentials）
#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DnsProviderExport {
    pub id: i64,
    pub provider: String,
    pub name: String,
    /// credentials 已脱敏，导入时需重新填写
    #[serde(default)]
    pub credentials: String,
    pub enabled: bool,
}

/// DDNS 任务导出项（去除运行时状态）
#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DdnsTaskExport {
    pub id: i64,
    pub name: String,
    pub dns_provider_id: i64,
    pub domains: String,
    pub record_type: String,
    pub ip_source: String,
    pub ip_detect_url: String,
    pub manual_ip: String,
    pub ttl: u32,
    pub check_interval: u32,
    pub enabled: bool,
}

/// 声明式导出项（去掉运行时元数据，只保留声明式字段）
#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclarativeRouteItem {
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserve_path: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_headers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_https: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsts: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lb_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_rewrite_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_rewrite_replacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditional_header_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditional_header_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_timeout_secs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_assets: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_ttl_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<DeclarativeLocationItem>,
}

/// 声明式 Location 规则导出项
#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclarativeLocationItem {
    pub path_pattern: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite_replacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
}

/// 声明式导出响应
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclarativeExport {
    pub routes: Vec<DeclarativeRouteItem>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/export/declarative",
    responses(
        (status = 200, description = "导出声明式配置")
    )
))]
pub async fn export_declarative(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
) -> Result<Json<DeclarativeExport>, ApiError> {
    let routes: Vec<RouteEntry> = state
        .shared
        .routes
        .iter()
        .map(|r| r.value().clone())
        .collect();

    let all_location_rules = location_rules_dao::list_all(&state.db).await?;

    let declarative_routes: Vec<DeclarativeRouteItem> = routes
        .into_iter()
        .map(|r| {
            let locations: Vec<DeclarativeLocationItem> = all_location_rules
                .iter()
                .filter(|l| l.domain == r.domain)
                .map(|l| DeclarativeLocationItem {
                    path_pattern: l.path_pattern.clone(),
                    match_type: if l.match_type == "prefix" {
                        None
                    } else {
                        Some(l.match_type.clone())
                    },
                    action: l.action.clone(),
                    redirect_url: l.redirect_url.clone(),
                    redirect_status: if l.redirect_status == 301 {
                        None
                    } else {
                        Some(l.redirect_status)
                    },
                    upstream: l.upstream.clone(),
                    rewrite_pattern: l.rewrite_pattern.clone(),
                    rewrite_replacement: l.rewrite_replacement.clone(),
                    enabled: if l.enabled { None } else { Some(false) },
                    priority: if l.priority == 0 {
                        None
                    } else {
                        Some(l.priority)
                    },
                })
                .collect();

            DeclarativeRouteItem {
                domain: r.domain,
                route_type: if r.route_type == "proxy" {
                    None
                } else {
                    Some(r.route_type)
                },
                upstream: if r.upstream.is_empty() {
                    None
                } else {
                    Some(r.upstream)
                },
                forward_scheme: r.forward_scheme,
                forward_domain: r.forward_domain,
                redirect_status_code: if r.redirect_status_code == 301 {
                    None
                } else {
                    Some(r.redirect_status_code)
                },
                preserve_path: if r.preserve_path { None } else { Some(false) },
                custom_content: r.custom_content,
                custom_content_type: if r.custom_content_type == "inline" {
                    None
                } else {
                    Some(r.custom_content_type)
                },
                custom_status_code: if r.custom_status_code == 0 {
                    None
                } else {
                    Some(r.custom_status_code)
                },
                custom_headers: r.custom_headers,
                ssl_enabled: if r.ssl_enabled { Some(true) } else { None },
                force_https: if r.force_https { Some(true) } else { None },
                hsts: if r.hsts { Some(true) } else { None },
                ssl_verify: if !r.ssl_verify { Some(false) } else { None },
                lb_policy: if r.lb_policy == "random" {
                    None
                } else {
                    Some(r.lb_policy)
                },
                grpc_enabled: if r.grpc_enabled { Some(true) } else { None },
                enabled: if !r.enabled { Some(false) } else { None },
                url_rewrite_pattern: r.url_rewrite_pattern,
                url_rewrite_replacement: r.url_rewrite_replacement,
                conditional_header_name: r.conditional_header_name,
                conditional_header_value: r.conditional_header_value,
                upstream_timeout_secs: if r.upstream_timeout_secs == 0 {
                    None
                } else {
                    Some(r.upstream_timeout_secs)
                },
                cache_assets: if r.cache_assets { Some(true) } else { None },
                cache_ttl_seconds: if r.cache_ttl_seconds == 0 {
                    None
                } else {
                    Some(r.cache_ttl_seconds)
                },
                locations,
            }
        })
        .collect();

    state
        .audit(
            "config_export_declarative",
            "system",
            &format!("routes:{}", declarative_routes.len()),
            &ip.to_string(),
        )
        .await;

    Ok(Json(DeclarativeExport {
        routes: declarative_routes,
    }))
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ImportRequest {
    pub data: ExportData,
    #[cfg_attr(feature = "swagger", schema(example = "skip"))]
    pub strategy: Option<String>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/export",
    responses(
        (status = 200, description = "导出所有配置")
    )
))]
pub async fn export(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
) -> Result<Json<ExportData>, ApiError> {
    let routes: Vec<RouteEntry> = state
        .shared
        .routes
        .iter()
        .map(|r| r.value().clone())
        .collect();
    let streams: Vec<StreamEntry> = state
        .shared
        .streams
        .iter()
        .map(|s| s.value().clone())
        .collect();

    let all_settings = settings_dao::list_all(&state.db).await?;
    let settings: Vec<SettingItem> = all_settings
        .into_iter()
        .filter(|(k, _)| !SENSITIVE_SETTINGS.contains(&k.as_str()))
        .map(|(key, value)| SettingItem { key, value })
        .collect();

    // Location 规则
    let location_rules = location_rules_dao::list_all(&state.db).await?;

    // SNI 级 ACL 规则
    let route_acl_rules = route_acl_rules_dao::list_all(&state.db).await?;

    // Location 级 ACL 规则（需要 location_rule_id 关联）
    let location_acl_rules = location_acl_rules_dao::list_all_for_export(&state.db).await?;

    // 访问规则
    let access_rules = access_rules_dao::list_all(&state.db).await?;

    // 规则组
    let rule_groups = rule_groups_dao::list_groups(&state.db).await?;

    // 规则组成员
    let mut rule_group_items = Vec::new();
    for group in &rule_groups {
        if let Some(gid) = group.id {
            let items = rule_groups_dao::list_group_items(&state.db, gid).await?;
            rule_group_items.extend(items);
        }
    }

    // SNI 级规则组绑定
    let route_rule_groups = rule_groups_dao::list_all_route_groups(&state.db).await?;

    // Location 级规则组绑定
    let location_rule_groups =
        location_acl_rules_dao::list_all_location_groups_for_export(&state.db).await?;

    // Basic Auth 规则
    let basic_auth_rules = basic_auth_rules_dao::list_all(&state.db).await?;

    // 限速规则
    let rate_limit_rules = rate_limit_rules_dao::list_all(&state.db).await?;

    // 证书记录
    let certs = certs_dao::list_all(&state.db).await?;

    // DNS 提供商（脱敏 credentials）
    let dns_providers_raw = dns_providers_dao::list(&state.db).await?;
    let dns_providers: Vec<DnsProviderExport> = dns_providers_raw
        .into_iter()
        .map(|p| DnsProviderExport {
            id: p.id,
            provider: p.provider,
            name: p.name,
            credentials: String::new(), // 脱敏：导出时清空
            enabled: p.enabled,
        })
        .collect();

    // DDNS 任务（去除运行时状态）
    let ddns_tasks_raw = ddns_tasks_dao::list(&state.db).await?;
    let ddns_tasks: Vec<DdnsTaskExport> = ddns_tasks_raw
        .into_iter()
        .map(|t| DdnsTaskExport {
            id: t.id,
            name: t.name,
            dns_provider_id: t.dns_provider_id,
            domains: t.domains,
            record_type: t.record_type,
            ip_source: t.ip_source,
            ip_detect_url: t.ip_detect_url,
            manual_ip: t.manual_ip,
            ttl: t.ttl,
            check_interval: t.check_interval,
            enabled: t.enabled,
        })
        .collect();

    // 通知渠道
    let notification_channels = notifications_dao::list_channels(&state.db).await?;

    // 通知规则
    let notification_rules = notifications_dao::list_rules(&state.db).await?;

    state
        .audit(
            "config_export",
            "system",
            &format!(
                "routes:{} streams:{} settings:{} locations:{} certs:{} dns:{} ddns:{}",
                routes.len(),
                streams.len(),
                settings.len(),
                location_rules.len(),
                certs.len(),
                dns_providers.len(),
                ddns_tasks.len(),
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(ExportData {
        version: EXPORT_VERSION.to_string(),
        routes,
        streams,
        settings,
        location_rules,
        route_acl_rules,
        location_acl_rules,
        access_rules,
        rule_groups,
        rule_group_items,
        route_rule_groups,
        location_rule_groups,
        basic_auth_rules,
        rate_limit_rules,
        certs,
        dns_providers,
        ddns_tasks,
        notification_channels,
        notification_rules,
    }))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/import",
    request_body = ImportRequest,
    responses(
        (status = 200, description = "导入配置成功")
    )
))]
pub async fn import(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<ImportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let strategy = req.strategy.as_deref().unwrap_or("skip");
    let overwrite = strategy == "overwrite";

    let mut routes_imported = 0u64;
    let mut routes_skipped = 0u64;
    let mut streams_imported = 0u64;
    let mut streams_skipped = 0u64;
    let mut settings_imported = 0u64;
    let mut settings_skipped = 0u64;
    let mut location_rules_imported = 0u64;
    let mut route_acl_imported = 0u64;
    let mut location_acl_imported = 0u64;
    let mut access_rules_imported = 0u64;
    let mut rule_groups_imported = 0u64;
    let mut basic_auth_imported = 0u64;
    let mut rate_limit_imported = 0u64;
    let mut certs_imported = 0u64;
    let mut dns_providers_imported = 0u64;
    let mut ddns_imported = 0u64;
    let mut notification_channels_imported = 0u64;
    let mut notification_rules_imported = 0u64;

    // ========== 1. 访问规则（IP 黑白名单 / GeoIP）==========
    // 先导入基础规则，后续 ACL 绑定需要引用新 ID
    let mut access_rule_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    // 加载已有规则，用于 skip 策略
    let existing_access_rules = access_rules_dao::list_all(&state.db)
        .await
        .unwrap_or_default();
    let existing_access_names: std::collections::HashSet<String> = existing_access_rules
        .iter()
        .map(|r| r.name.clone())
        .collect();
    for rule in &req.data.access_rules {
        let old_id = rule.id.unwrap_or(0);
        // skip 策略：如果同名规则已存在，映射到已有 ID
        if existing_access_names.contains(&rule.name) {
            if let Some(existing) = existing_access_rules.iter().find(|r| r.name == rule.name) {
                access_rule_id_map.insert(old_id, existing.id.unwrap_or(old_id));
            }
            continue;
        }
        let new_id = access_rules_dao::insert(&state.db, rule).await?;
        access_rule_id_map.insert(old_id, new_id);
        access_rules_imported += 1;
    }

    // ========== 2. Basic Auth 规则 ==========
    let mut basic_auth_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    let existing_basic_auth = basic_auth_rules_dao::list_all(&state.db)
        .await
        .unwrap_or_default();
    let existing_ba_usernames: std::collections::HashSet<String> = existing_basic_auth
        .iter()
        .map(|r| r.username.clone())
        .collect();
    for rule in &req.data.basic_auth_rules {
        let old_id = rule.id.unwrap_or(0);
        if existing_ba_usernames.contains(&rule.username) {
            if let Some(existing) = existing_basic_auth
                .iter()
                .find(|r| r.username == rule.username)
            {
                basic_auth_id_map.insert(old_id, existing.id.unwrap_or(old_id));
            }
            continue;
        }
        let new_id = basic_auth_rules_dao::insert(&state.db, rule).await?;
        basic_auth_id_map.insert(old_id, new_id);
        basic_auth_imported += 1;
    }

    // ========== 3. 限速规则 ==========
    let mut rate_limit_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    for rule in &req.data.rate_limit_rules {
        let old_id = rule.id.unwrap_or(0);
        let existing_rate_limits = rate_limit_rules_dao::list_all(&state.db)
            .await
            .unwrap_or_default();
        if existing_rate_limits.iter().any(|r| r.name == rule.name) {
            if let Some(existing) = existing_rate_limits.iter().find(|r| r.name == rule.name) {
                rate_limit_id_map.insert(old_id, existing.id.unwrap_or(old_id));
            }
            continue;
        }
        let new_id = rate_limit_rules_dao::insert(&state.db, rule).await?;
        rate_limit_id_map.insert(old_id, new_id);
        rate_limit_imported += 1;
    }

    // ========== 4. 规则组 ==========
    let mut rule_group_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    let existing_groups = rule_groups_dao::list_groups(&state.db)
        .await
        .unwrap_or_default();
    let existing_group_names: std::collections::HashSet<String> =
        existing_groups.iter().map(|g| g.name.clone()).collect();
    for group in &req.data.rule_groups {
        let old_id = group.id.unwrap_or(0);
        if existing_group_names.contains(&group.name) {
            if let Some(existing) = existing_groups.iter().find(|g| g.name == group.name) {
                rule_group_id_map.insert(old_id, existing.id.unwrap_or(old_id));
            }
            continue;
        }
        let new_id = rule_groups_dao::create_group(
            &state.db,
            &group.name,
            group.description.as_deref(),
            &group.deny_action,
            group.enabled,
        )
        .await?;
        rule_group_id_map.insert(old_id, new_id);
        rule_groups_imported += 1;
    }

    // 规则组成员（映射 ID）
    for item in &req.data.rule_group_items {
        let new_group_id = rule_group_id_map
            .get(&item.group_id)
            .copied()
            .unwrap_or(item.group_id);
        let new_rule_id = match item.rule_type.as_str() {
            "ip_whitelist" | "ip_blacklist" => access_rule_id_map
                .get(&item.rule_id)
                .copied()
                .unwrap_or(item.rule_id),
            "basic_auth" => basic_auth_id_map
                .get(&item.rule_id)
                .copied()
                .unwrap_or(item.rule_id),
            "rate_limit" => rate_limit_id_map
                .get(&item.rule_id)
                .copied()
                .unwrap_or(item.rule_id),
            _ => item.rule_id,
        };
        rule_groups_dao::add_group_item(
            &state.db,
            new_group_id,
            &item.section,
            &item.rule_type,
            new_rule_id,
        )
        .await
        .ok(); // 忽略重复插入错误
    }

    // ========== 5. DNS 提供商 ==========
    let mut dns_provider_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    for dp in &req.data.dns_providers {
        // credentials 已脱敏，跳过空的
        if dp.credentials.is_empty() {
            tracing::warn!(dns_provider = %dp.name, "DNS 提供商 credentials 已脱敏，跳过导入");
            continue;
        }
        let old_id = dp.id;
        let create_req = dns_providers_dao::DnsProviderCreate {
            provider: dp.provider.clone(),
            name: dp.name.clone(),
            credentials: dp.credentials.clone(),
            enabled: Some(dp.enabled),
        };
        let new_id = dns_providers_dao::create(&state.db, &create_req).await?;
        dns_provider_id_map.insert(old_id, new_id);
        dns_providers_imported += 1;
    }

    // ========== 6. DDNS 任务 ==========
    for task in &req.data.ddns_tasks {
        let new_dns_provider_id = dns_provider_id_map
            .get(&task.dns_provider_id)
            .copied()
            .unwrap_or(task.dns_provider_id);
        let create_req = ddns_tasks_dao::DdnsTaskCreate {
            name: task.name.clone(),
            dns_provider_id: new_dns_provider_id,
            domains: task.domains.clone(),
            record_type: if task.record_type.is_empty() {
                None
            } else {
                Some(task.record_type.clone())
            },
            ip_source: if task.ip_source.is_empty() {
                None
            } else {
                Some(task.ip_source.clone())
            },
            ip_detect_url: if task.ip_detect_url.is_empty() {
                None
            } else {
                Some(task.ip_detect_url.clone())
            },
            manual_ip: if task.manual_ip.is_empty() {
                None
            } else {
                Some(task.manual_ip.clone())
            },
            ttl: if task.ttl == 0 { None } else { Some(task.ttl) },
            check_interval: if task.check_interval == 0 {
                None
            } else {
                Some(task.check_interval)
            },
            enabled: Some(task.enabled),
        };
        ddns_tasks_dao::create(&state.db, &create_req).await.ok(); // 忽略重复
        ddns_imported += 1;
    }

    // ========== 7. 证书记录 ==========
    let mut cert_id_map: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
    let existing_certs = certs_dao::list_all(&state.db).await.unwrap_or_default();
    let existing_cert_domains: std::collections::HashSet<String> =
        existing_certs.iter().map(|c| c.domain.clone()).collect();
    for cert in &req.data.certs {
        let old_id = cert.id;
        // skip 策略：如果同域名证书已存在，映射到已有 ID
        if existing_cert_domains.contains(&cert.domain) {
            if let Some(existing) = existing_certs.iter().find(|c| c.domain == cert.domain) {
                cert_id_map.insert(old_id, existing.id);
            }
            continue;
        }
        let mut new_cert = cert.clone();
        new_cert.id = 0; // 让数据库分配新 ID
        if let Some(dpid) = new_cert.dns_provider_id {
            new_cert.dns_provider_id = dns_provider_id_map.get(&dpid).copied();
        }
        let new_id = certs_dao::upsert(&state.db, &new_cert).await?;
        cert_id_map.insert(old_id, new_id);
        certs_imported += 1;
    }

    // ========== 8. 通知渠道 ==========
    let mut notification_channel_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    let existing_channels = notifications_dao::list_channels(&state.db)
        .await
        .unwrap_or_default();
    let existing_channel_names: std::collections::HashSet<String> =
        existing_channels.iter().map(|c| c.name.clone()).collect();
    for ch in &req.data.notification_channels {
        let old_id = ch.id;
        if existing_channel_names.contains(&ch.name) {
            if let Some(existing) = existing_channels.iter().find(|c| c.name == ch.name) {
                notification_channel_id_map.insert(old_id, existing.id);
            }
            continue;
        }
        let new_id = notifications_dao::create_channel(
            &state.db,
            &ch.name,
            &ch.channel_type,
            &ch.config,
            ch.enabled,
        )
        .await?;
        notification_channel_id_map.insert(old_id, new_id);
        notification_channels_imported += 1;
    }

    // ========== 9. 通知规则 ==========
    for rule in &req.data.notification_rules {
        let new_channel_id = notification_channel_id_map
            .get(&rule.channel_id)
            .copied()
            .unwrap_or(rule.channel_id);
        notifications_dao::create_rule(
            &state.db,
            &rule.name,
            &rule.event_type,
            new_channel_id,
            rule.enabled,
            rule.debounce_secs,
        )
        .await
        .ok(); // 忽略 UNIQUE 冲突
        notification_rules_imported += 1;
    }

    // ========== 10. 路由规则（原有逻辑）==========
    for entry in req.data.routes {
        if mellona_core::types::validate_domain(&entry.domain).is_err() {
            routes_skipped += 1;
            continue;
        }

        if let Some(ref url) = entry.health_webhook_url {
            if validate_webhook_url(url).is_err() {
                routes_skipped += 1;
                continue;
            }
        }

        match entry.route_type.as_str() {
            "proxy" => {
                if validate_upstream(&entry.upstream).is_err() {
                    routes_skipped += 1;
                    continue;
                }
            }
            "redirect" => {
                if entry.forward_domain.as_deref().unwrap_or("").is_empty() {
                    routes_skipped += 1;
                    continue;
                }
            }
            "custom" => {
                let content = entry.custom_content.as_deref().unwrap_or("");
                if content.is_empty() {
                    routes_skipped += 1;
                    continue;
                }
                if entry.custom_content_type == "file"
                    && mellona_core::path_util::validate_file_path(content).is_err()
                {
                    routes_skipped += 1;
                    continue;
                }
            }
            _ => {
                routes_skipped += 1;
                continue;
            }
        }

        let exists = state.shared.routes.contains_key(&entry.domain);

        if exists && !overwrite {
            routes_skipped += 1;
            continue;
        }

        // 映射 ssl_cert_id
        let mut entry = entry;
        if let Some(cert_id) = entry.ssl_cert_id {
            entry.ssl_cert_id = cert_id_map.get(&cert_id).copied();
        }

        if entry.ssl_enabled
            && let (Some(cp), Some(kp)) = (&entry.cert_path, &entry.key_path)
        {
            match mellona_core::SharedState::load_cert(cp, kp) {
                Ok(parsed) => {
                    state.shared.certs.insert(entry.domain.clone(), parsed);
                }
                Err(e) => {
                    tracing::warn!(domain = %entry.domain, error = %e, "导入时证书加载失败");
                }
            }
        }

        if exists {
            routes_dao::update(&state.db, &entry.domain, &entry).await?;
        } else {
            routes_dao::insert(&state.db, &entry).await?;
        }
        state.shared.routes.insert(entry.domain.clone(), entry);
        routes_imported += 1;
    }

    // ========== 11. Location 规则 ==========
    let mut location_rule_id_map: std::collections::HashMap<i64, i64> =
        std::collections::HashMap::new();
    let existing_location_rules = location_rules_dao::list_all(&state.db)
        .await
        .unwrap_or_default();
    for mut rule in req.data.location_rules {
        let old_id = rule.id;
        rule.id = 0; // 让数据库分配新 ID
        // 只导入属于已存在路由域名的 Location 规则
        if !state.shared.routes.contains_key(&rule.domain) {
            tracing::warn!(domain = %rule.domain, "Location 规则的域名不存在，跳过");
            continue;
        }
        // skip 策略：如果同域名同路径的规则已存在，映射到已有 ID
        if let Some(existing) = existing_location_rules
            .iter()
            .find(|r| r.domain == rule.domain && r.path_pattern == rule.path_pattern)
        {
            location_rule_id_map.insert(old_id, existing.id);
            continue;
        }
        match location_rules_dao::insert(&state.db, &rule).await {
            Ok(new_id) => {
                location_rule_id_map.insert(old_id, new_id);
                location_rules_imported += 1;
            }
            Err(e) => {
                tracing::warn!(domain = %rule.domain, error = %e, "导入 Location 规则失败");
            }
        }
    }

    // ========== 12. SNI 级 ACL 规则 ==========
    for acl in req.data.route_acl_rules {
        // 映射 rule_id
        let new_rule_id = match acl.rule_type.as_str() {
            "ip_whitelist" | "ip_blacklist" => access_rule_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            "basic_auth" => basic_auth_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            "rate_limit" => rate_limit_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            _ => acl.rule_id,
        };
        // 只绑定到已存在的域名
        if state.shared.routes.contains_key(&acl.domain) {
            route_acl_rules_dao::bind(
                &state.db,
                &acl.domain,
                &acl.rule_type,
                new_rule_id,
                &acl.deny_action,
            )
            .await
            .ok();
            route_acl_imported += 1;
        }
    }

    // ========== 13. Location 级 ACL 规则 ==========
    for acl in req.data.location_acl_rules {
        let new_location_rule_id = location_rule_id_map
            .get(&acl.location_rule_id)
            .copied()
            .unwrap_or(acl.location_rule_id);
        let new_rule_id = match acl.rule_type.as_str() {
            "ip_whitelist" | "ip_blacklist" => access_rule_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            "basic_auth" => basic_auth_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            "rate_limit" => rate_limit_id_map
                .get(&acl.rule_id)
                .copied()
                .unwrap_or(acl.rule_id),
            _ => acl.rule_id,
        };
        location_acl_rules_dao::insert(
            &state.db,
            new_location_rule_id,
            &acl.rule_type,
            new_rule_id,
            &acl.deny_action,
        )
        .await
        .ok();
        location_acl_imported += 1;
    }

    // ========== 14. SNI 级规则组绑定 ==========
    for rg in req.data.route_rule_groups {
        let new_group_id = rule_group_id_map
            .get(&rg.group_id)
            .copied()
            .unwrap_or(rg.group_id);
        if state.shared.routes.contains_key(&rg.domain) {
            rule_groups_dao::bind_route_group(&state.db, &rg.domain, new_group_id)
                .await
                .ok();
        }
    }

    // ========== 15. Location 级规则组绑定 ==========
    // 按 location_rule_id 分组，避免 set_location_groups 替换模式覆盖
    let mut location_group_map: std::collections::HashMap<i64, Vec<i64>> =
        std::collections::HashMap::new();
    for lg in req.data.location_rule_groups {
        let new_location_rule_id = location_rule_id_map
            .get(&lg.location_rule_id)
            .copied()
            .unwrap_or(lg.location_rule_id);
        let new_group_id = rule_group_id_map
            .get(&lg.group_id)
            .copied()
            .unwrap_or(lg.group_id);
        location_group_map
            .entry(new_location_rule_id)
            .or_default()
            .push(new_group_id);
    }
    for (location_rule_id, group_ids) in location_group_map {
        location_acl_rules_dao::set_location_groups(&state.db, location_rule_id, &group_ids)
            .await
            .ok();
    }

    // ========== 16. 设置（原有逻辑）==========
    for item in req.data.settings {
        if SENSITIVE_SETTINGS.contains(&item.key.as_str()) {
            settings_skipped += 1;
            continue;
        }
        if !EXPORTABLE_SETTINGS.contains(&item.key.as_str()) {
            settings_skipped += 1;
            continue;
        }

        settings_dao::set(&state.db, &item.key, &item.value).await?;
        state.shared.set_setting(&item.key, &item.value);
        settings_imported += 1;
    }

    // ========== 17. Stream（原有逻辑）==========
    for entry in req.data.streams {
        if entry.name.is_empty() {
            streams_skipped += 1;
            continue;
        }
        if entry.protocol != "tcp" && entry.protocol != "udp" {
            streams_skipped += 1;
            continue;
        }
        if entry.listen_port == 0 || entry.target_port == 0 {
            streams_skipped += 1;
            continue;
        }
        if validate_target_addr(&entry.target_addr).is_err() {
            streams_skipped += 1;
            continue;
        }

        let exists = state.shared.streams.contains_key(&entry.name);

        if exists && !overwrite {
            streams_skipped += 1;
            continue;
        }

        if exists {
            streams_dao::update(&state.db, &entry.name, &entry).await?;
        } else {
            streams_dao::insert(&state.db, &entry).await?;
        }
        state.shared.streams.insert(entry.name.clone(), entry);
        streams_imported += 1;
    }

    // 刷新路由相关的内存缓存
    let all_domains: Vec<String> = state
        .shared
        .routes
        .iter()
        .map(|r| r.key().clone())
        .collect();
    for domain in &all_domains {
        state.reload_location_rules(domain).await;
        state.rebuild_domain_acl_rules(domain).await;
        state.rebuild_rule_group_checker_for_domain(domain).await;
    }

    state
        .audit(
            "config_import",
            "system",
            &format!(
                "routes:{} streams:{} settings:{} locations:{} acl:{} certs:{} dns:{} ddns:{}",
                routes_imported,
                streams_imported,
                settings_imported,
                location_rules_imported,
                route_acl_imported + location_acl_imported,
                certs_imported,
                dns_providers_imported,
                ddns_imported,
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({
        "ok": true,
        "routes_imported": routes_imported,
        "routes_skipped": routes_skipped,
        "streams_imported": streams_imported,
        "streams_skipped": streams_skipped,
        "settings_imported": settings_imported,
        "settings_skipped": settings_skipped,
        "location_rules_imported": location_rules_imported,
        "route_acl_imported": route_acl_imported,
        "location_acl_imported": location_acl_imported,
        "access_rules_imported": access_rules_imported,
        "rule_groups_imported": rule_groups_imported,
        "basic_auth_imported": basic_auth_imported,
        "rate_limit_imported": rate_limit_imported,
        "certs_imported": certs_imported,
        "dns_providers_imported": dns_providers_imported,
        "ddns_imported": ddns_imported,
        "notification_channels_imported": notification_channels_imported,
        "notification_rules_imported": notification_rules_imported,
    })))
}
