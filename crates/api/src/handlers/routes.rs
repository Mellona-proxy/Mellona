use axum::Json;
use axum::extract::{Query, State};
use mellona_core::CoreError;
use mellona_core::types::{
    DomainQuery, ListParams, LocationRule, PagedResponse, RouteEntry, validate_upstream,
};
use mellona_db::dao::{
    certs_dao, location_acl_rules_dao, location_rules_dao, route_acl_rules_dao, routes_dao,
    rule_groups_dao, settings_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

/// 同步路由的缓存策略到 SharedState
fn sync_cache_policy(shared: &mellona_core::SharedState, route: &RouteEntry) {
    // 当前 SNI 级路由 route_path_prefix 为空，未来路径级路由会有值
    let policy_key = mellona_core::cache::make_policy_key(&route.domain, "");
    let cache_config = mellona_core::cache::CacheConfig {
        enabled: route.cache_assets,
        ttl_seconds: if route.cache_ttl_seconds > 0 {
            route.cache_ttl_seconds
        } else {
            86400
        },
        path_prefixes: route.cache_path_prefixes.clone(),
        route_path_prefix: String::new(), // SNI 级路由为空
    };
    shared.cache_policies.insert(policy_key, cache_config);
}

/// 同步金丝雀权重到 SharedState
fn sync_canary_weight(shared: &mellona_core::SharedState, route: &RouteEntry) {
    if route.canary_enabled && route.canary_status == "running" {
        shared.canary_weights.insert(
            route.domain.clone(),
            mellona_core::load_balance::GradualWeight::new(
                route.canary_start_percent as f64 / 100.0,
                route.canary_end_percent as f64 / 100.0,
                route.canary_duration_secs,
            ),
        );
    } else {
        shared.canary_weights.remove(&route.domain);
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateRouteRequest {
    pub route_type: Option<String>,
    pub upstream: Option<String>,
    pub forward_scheme: Option<String>,
    pub forward_domain: Option<String>,
    pub redirect_status_code: Option<u16>,
    pub preserve_path: Option<bool>,
    pub custom_content: Option<String>,
    pub custom_content_type: Option<String>,
    pub custom_status_code: Option<u16>,
    pub custom_headers: Option<String>,
    pub url_rewrite_pattern: Option<String>,
    pub url_rewrite_replacement: Option<String>,
    pub conditional_header_name: Option<String>,
    pub conditional_header_value: Option<String>,
    pub ssl_enabled: Option<bool>,
    pub force_https: Option<bool>,
    pub hsts: Option<bool>,
    pub hsts_subdomains: Option<bool>,
    pub hsts_preload: Option<bool>,
    pub cache_assets: Option<bool>,
    pub min_http_version: Option<String>,
    pub cert_path: Option<Option<String>>,
    pub key_path: Option<Option<String>>,
    pub ssl_verify: Option<bool>,
    pub enable_x_content_type_options: Option<bool>,
    pub enable_x_frame_options: Option<bool>,
    pub enable_referrer_policy: Option<bool>,
    pub lb_policy: Option<String>,
    pub lb_weights: Option<String>,
    pub enabled: Option<bool>,
    pub health_webhook_url: Option<String>,
    pub cache_ttl_seconds: Option<u32>,
    pub cache_path_prefixes: Option<Vec<String>>,
    pub ssl_cert_id: Option<Option<i64>>,
    pub circuit_breaker_enabled: Option<bool>,
    pub cb_window_secs: Option<u32>,
    pub cb_failure_percent: Option<u32>,
    pub cb_min_requests: Option<u32>,
    pub cb_recovery_secs: Option<u64>,
    pub slow_start_secs: Option<u64>,
    pub upstream_timeout_secs: Option<u32>,
    pub multi_backend: Option<bool>,
    pub grpc_enabled: Option<bool>,
    pub canary_enabled: Option<bool>,
    pub canary_target_index: Option<u32>,
    pub canary_start_percent: Option<u32>,
    pub canary_end_percent: Option<u32>,
    pub canary_duration_secs: Option<u64>,
    pub canary_status: Option<String>,
    pub canary_error_threshold_percent: Option<u32>,
    pub canary_min_requests: Option<u32>,
}

/// 从更新请求中提取变更字段，生成人类可读的变更描述
fn build_route_update_detail(req: &UpdateRouteRequest) -> String {
    let mut changes: Vec<String> = Vec::new();

    if req.route_type.is_some() {
        changes.push("路由类型".into());
    }
    if req.upstream.is_some() {
        changes.push("上游地址".into());
    }
    if req.forward_scheme.is_some() {
        changes.push("转发协议".into());
    }
    if req.forward_domain.is_some() {
        changes.push("转发域名".into());
    }
    if req.redirect_status_code.is_some() {
        changes.push("重定向状态码".into());
    }
    if req.preserve_path.is_some() {
        changes.push("保留路径".into());
    }
    if req.custom_content.is_some() {
        changes.push("自定义内容".into());
    }
    if req.custom_content_type.is_some() {
        changes.push("内容类型".into());
    }
    if req.custom_status_code.is_some() {
        changes.push("自定义状态码".into());
    }
    if req.custom_headers.is_some() {
        changes.push("自定义头".into());
    }
    if req.url_rewrite_pattern.is_some() {
        changes.push("URL重写规则".into());
    }
    if req.url_rewrite_replacement.is_some() {
        changes.push("URL重写替换".into());
    }
    if req.conditional_header_name.is_some() {
        changes.push("条件头名称".into());
    }
    if req.conditional_header_value.is_some() {
        changes.push("条件头值".into());
    }
    if req.ssl_enabled.is_some() {
        changes.push("HTTPS".into());
    }
    if req.force_https.is_some() {
        changes.push("强制HTTPS".into());
    }
    if req.hsts.is_some() {
        changes.push("HSTS".into());
    }
    if req.hsts_subdomains.is_some() {
        changes.push("HSTS子域名".into());
    }
    if req.hsts_preload.is_some() {
        changes.push("HSTS预加载".into());
    }
    if req.cache_assets.is_some() {
        changes.push("缓存".into());
    }
    if req.cache_ttl_seconds.is_some() {
        changes.push("缓存TTL".into());
    }
    if req.cache_path_prefixes.is_some() {
        changes.push("缓存路径前缀".into());
    }
    if req.min_http_version.is_some() {
        changes.push("最低HTTP版本".into());
    }
    if req.cert_path.is_some() {
        changes.push("证书路径".into());
    }
    if req.key_path.is_some() {
        changes.push("私钥路径".into());
    }
    if req.ssl_cert_id.is_some() {
        changes.push("证书记录".into());
    }
    if req.ssl_verify.is_some() {
        changes.push("SSL验证".into());
    }
    if req.enable_x_content_type_options.is_some() {
        changes.push("X-Content-Type-Options".into());
    }
    if req.enable_x_frame_options.is_some() {
        changes.push("X-Frame-Options".into());
    }
    if req.enable_referrer_policy.is_some() {
        changes.push("Referrer-Policy".into());
    }
    if req.lb_policy.is_some() {
        changes.push("负载均衡策略".into());
    }
    if req.lb_weights.is_some() {
        changes.push("负载均衡权重".into());
    }
    if req.enabled.is_some() {
        changes.push("启用状态".into());
    }
    if req.health_webhook_url.is_some() {
        changes.push("健康Webhook".into());
    }
    if req.circuit_breaker_enabled.is_some() {
        changes.push("熔断器".into());
    }
    if req.cb_window_secs.is_some() {
        changes.push("熔断窗口".into());
    }
    if req.cb_failure_percent.is_some() {
        changes.push("熔断失败率".into());
    }
    if req.cb_min_requests.is_some() {
        changes.push("熔断最小请求数".into());
    }
    if req.cb_recovery_secs.is_some() {
        changes.push("熔断恢复时间".into());
    }
    if req.slow_start_secs.is_some() {
        changes.push("慢启动时间".into());
    }
    if req.upstream_timeout_secs.is_some() {
        changes.push("上游超时".into());
    }
    if req.multi_backend.is_some() {
        changes.push("多后端模式".into());
    }
    if req.grpc_enabled.is_some() {
        changes.push("gRPC".into());
    }
    if req.canary_enabled.is_some() {
        changes.push("金丝雀发布".into());
    }
    if req.canary_target_index.is_some() {
        changes.push("金丝雀目标".into());
    }
    if req.canary_start_percent.is_some() {
        changes.push("金丝雀起始比例".into());
    }
    if req.canary_end_percent.is_some() {
        changes.push("金丝雀目标比例".into());
    }
    if req.canary_duration_secs.is_some() {
        changes.push("金丝雀持续时间".into());
    }
    if req.canary_status.is_some() {
        changes.push("金丝雀状态".into());
    }
    if req.canary_error_threshold_percent.is_some() {
        changes.push("金丝雀错误阈值".into());
    }
    if req.canary_min_requests.is_some() {
        changes.push("金丝雀最小请求数".into());
    }

    if changes.is_empty() {
        String::new()
    } else {
        format!("变更: {}", changes.join(", "))
    }
}

fn validate_route_type(route_type: &str) -> Result<(), CoreError> {
    let valid_types = ["proxy", "redirect", "custom"];
    if !valid_types.contains(&route_type) {
        return Err(CoreError::BadRequest(format!(
            "route_type 必须是以下之一: {}",
            valid_types.join(", ")
        )));
    }
    Ok(())
}

fn validate_min_http_version(ver: &str) -> Result<(), CoreError> {
    let valid = ["1.0", "1.1", "2.0"];
    if !valid.contains(&ver) {
        return Err(CoreError::BadRequest(format!(
            "min_http_version 必须是以下之一: {}",
            valid.join(", ")
        )));
    }
    Ok(())
}

fn validate_custom_headers(headers_json: &str) -> Result<(), CoreError> {
    let parsed: serde_json::Map<String, serde_json::Value> = serde_json::from_str(headers_json)
        .map_err(|e| {
            CoreError::BadRequest(format!("custom_headers 不是合法的 JSON 对象: {}", e))
        })?;
    for (key, val) in &parsed {
        if http::header::HeaderName::from_bytes(key.as_bytes()).is_err() {
            return Err(CoreError::BadRequest(format!(
                "custom_headers 中键名 {} 不是合法的 HTTP 头名称",
                key
            )));
        }
        match val {
            serde_json::Value::String(s) => {
                if http::HeaderValue::from_str(s).is_err() {
                    return Err(CoreError::BadRequest(format!(
                        "custom_headers 中 {} 的值包含非法字符（不允许换行或空字节）",
                        key
                    )));
                }
            }
            serde_json::Value::Array(arr) => {
                for v in arr {
                    if let serde_json::Value::String(s) = v {
                        if http::HeaderValue::from_str(s).is_err() {
                            return Err(CoreError::BadRequest(format!(
                                "custom_headers 中 {} 的数组值包含非法字符",
                                key
                            )));
                        }
                    } else {
                        return Err(CoreError::BadRequest(format!(
                            "custom_headers 中 {} 的数组值必须全部为字符串",
                            key
                        )));
                    }
                }
            }
            _ => {
                return Err(CoreError::BadRequest(format!(
                    "custom_headers 中 {} 的值必须为字符串或字符串数组",
                    key
                )));
            }
        }
    }
    Ok(())
}

fn validate_url_rewrite(pattern: &str) -> Result<(), CoreError> {
    regex::Regex::new(pattern)
        .map_err(|e| CoreError::BadRequest(format!("url_rewrite_pattern 正则语法错误: {}", e)))?;
    Ok(())
}

fn validate_lb_weights(weights: &str) -> Result<(), CoreError> {
    if weights.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = weights.split(',').collect();
    if parts.len() < 2 {
        return Err(CoreError::BadRequest(
            "lb_weights 至少需要两个权重值，以逗号分隔".to_string(),
        ));
    }
    for (i, p) in parts.iter().enumerate() {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            return Err(CoreError::BadRequest(format!(
                "lb_weights 第 {} 个权重值为空",
                i + 1
            )));
        }
        if trimmed.parse::<u32>().is_err() {
            return Err(CoreError::BadRequest(format!(
                "lb_weights 第 {} 个值 {} 不是有效的正整数",
                i + 1,
                trimmed
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_webhook_url(url: &str) -> Result<(), CoreError> {
    if url.is_empty() {
        return Ok(());
    }
    let parsed = url::Url::parse(url)
        .map_err(|e| CoreError::BadRequest(format!("health_webhook_url 格式无效: {}", e)))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(CoreError::BadRequest(
            "health_webhook_url 必须以 http:// 或 https:// 开头".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::BadRequest("health_webhook_url 缺少主机名".to_string()))?;
    // Url::host_str() 对 IPv6 返回 [::1] 含方括号，需去除后再检查
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if is_private_host(host) {
        return Err(CoreError::BadRequest(
            "health_webhook_url 不允许指向内网地址".to_string(),
        ));
    }
    Ok(())
}

/// 检查 host 是否为内网/保留地址
fn is_private_host(host: &str) -> bool {
    // IPv4
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        return ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
            || ip.is_multicast()
            // 0.0.0.0/8
            || o[0] == 0
            // 100.64.0.0/10 (CGN, RFC6598)
            || (o[0] == 100 && (o[1] & 0xC0) == 64)
            // 192.0.0.0/24, 192.0.2.0/24 (IETF protocol / documentation)
            || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
            // 198.18.0.0/15 (benchmarking)
            || (o[0] == 198 && o[1] >= 18 && o[1] <= 19)
            // 198.51.100.0/24, 203.0.113.0/24 (documentation)
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            // 240.0.0.0/4 (reserved)
            || o[0] >= 240;
    }
    // IPv6
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        // IPv6 映射 IPv4 地址 (::ffff:x.x.x.x)
        if let Some(ipv4) = ip.to_ipv4_mapped() {
            return is_private_host(&ipv4.to_string());
        }
        let s = ip.segments();
        return ip.is_loopback() || ip.is_unspecified()
            // fe80::/10 (链路本地)
            || (s[0] & 0xFFC0) == 0xFE80
            // fc00::/7 (唯一本地地址 ULA)
            || (s[0] & 0xFE00) == 0xFC00
            // ff00::/8 (组播)
            || (s[0] & 0xFF00) == 0xFF00;
    }
    // 域名：检查常见内网域名
    matches!(host, "localhost" | "localhost.localdomain")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/routes",
    params(ListParams),
    responses(
        (status = 200, description = "获取路由规则列表")
    )
))]
pub async fn list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Json<PagedResponse<RouteEntry>> {
    let routes: Vec<RouteEntry> = state
        .shared
        .routes
        .iter()
        .map(|r| r.value().clone())
        .collect();

    let keyword = params.keyword().map(String::from);
    let route_type = params.route_type().map(String::from);

    if keyword.is_some() || route_type.is_some() {
        let kw_lower = keyword.unwrap_or_default().to_lowercase();
        let rt = route_type.unwrap_or_default();
        Json(PagedResponse::new_filtered(routes, &params, |r| {
            let kw_match = kw_lower.is_empty()
                || r.domain.to_lowercase().contains(&kw_lower)
                || r.upstream.to_lowercase().contains(&kw_lower);
            let rt_match = rt.is_empty() || r.route_type == rt;
            kw_match && rt_match
        }))
    } else {
        Json(PagedResponse::new(routes, &params))
    }
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/routes",
    request_body = RouteEntry,
    responses(
        (status = 200, description = "创建路由规则成功"),
        (status = 400, description = "参数错误"),
        (status = 409, description = "域名已存在")
    )
))]
pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(entry): Json<RouteEntry>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_route_type(&entry.route_type)?;

    mellona_core::types::validate_domain(&entry.domain).map_err(CoreError::InvalidDomain)?;

    if entry.route_type == "proxy" {
        validate_upstream(&entry.upstream).map_err(CoreError::InvalidUpstream)?;
    }

    if entry.route_type == "redirect" {
        if entry.forward_domain.as_deref().unwrap_or("").is_empty() {
            return Err(
                CoreError::BadRequest("重定向主机必须指定 forward_domain".to_string()).into(),
            );
        }
        mellona_core::types::validate_domain(entry.forward_domain.as_deref().unwrap())
            .map_err(|e| CoreError::BadRequest(format!("forward_domain 格式无效: {}", e)))?;
        let valid_codes: &[u16] = &[300, 301, 302, 303, 304, 307, 308];
        if !valid_codes.contains(&entry.redirect_status_code) {
            return Err(CoreError::BadRequest(format!(
                "redirect_status_code 必须是以下之一: {}",
                valid_codes
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .into());
        }
        if let Some(ref scheme) = entry.forward_scheme
            && !scheme.is_empty()
            && scheme != "http"
            && scheme != "https"
        {
            return Err(
                CoreError::BadRequest("forward_scheme 必须是 http 或 https".to_string()).into(),
            );
        }
    }

    if entry.route_type == "custom" {
        let valid_content_types = ["inline", "file"];
        if !valid_content_types.contains(&entry.custom_content_type.as_str()) {
            return Err(CoreError::BadRequest(format!(
                "custom_content_type 必须是以下之一: {}",
                valid_content_types.join(", ")
            ))
            .into());
        }
        if entry.custom_content_type == "inline"
            && entry.custom_content.as_deref().unwrap_or("").is_empty()
        {
            return Err(CoreError::BadRequest(
                "自定义页面(内联)必须指定 custom_content".to_string(),
            )
            .into());
        }
        if entry.custom_content_type == "file" {
            let file_path = entry.custom_content.as_deref().unwrap_or("");
            if file_path.is_empty() {
                return Err(CoreError::BadRequest(
                    "自定义页面(文件)必须在 custom_content 中指定文件路径".to_string(),
                )
                .into());
            }
            mellona_core::path_util::validate_file_path(file_path)
                .map_err(CoreError::BadRequest)?;
        }
    }

    if let Some(ref headers_json) = entry.custom_headers
        && !headers_json.is_empty()
    {
        validate_custom_headers(headers_json)?;
    }

    if let Some(ref pattern) = entry.url_rewrite_pattern
        && !pattern.is_empty()
    {
        validate_url_rewrite(pattern)?;
    }

    if entry.ssl_enabled {
        // 检查引用的证书是否已被吊销
        if let Some(cert_id) = entry.ssl_cert_id {
            if let Ok(Some(cert)) = certs_dao::get_by_id(&state.db, cert_id).await {
                if cert.revoked {
                    return Err(CoreError::BadRequest(
                        "该证书已被吊销，无法使用。请删除旧证书并重新签发".to_string(),
                    )
                    .into());
                }
            }
        }
        if let Some(ref cp) = entry.cert_path {
            mellona_core::path_util::validate_cert_path(cp).map_err(CoreError::BadRequest)?;
        }
        if let Some(ref kp) = entry.key_path {
            mellona_core::path_util::validate_cert_path(kp).map_err(CoreError::BadRequest)?;
        }
        // ssl_enabled=true 但没有手动证书路径时，需要 ACME 邮箱才能自动签发
        if entry.cert_path.is_none() || entry.key_path.is_none() {
            let acme_email = settings_dao::get(&state.db, "acme_email").await?;
            if acme_email.is_empty() {
                return Err(CoreError::BadRequest(
                    "启用 HTTPS 需要配置 ACME 邮箱才能自动签发证书，请先在设置中填写 ACME 邮箱"
                        .to_string(),
                )
                .into());
            }
        }
    }

    validate_min_http_version(&entry.min_http_version)?;

    {
        let valid_policies = ["random", "round_robin", "weighted_random", "ip_hash"];
        let policy: &str = if entry.lb_policy.is_empty() {
            "random"
        } else {
            &entry.lb_policy
        };
        if !valid_policies.contains(&policy) {
            return Err(CoreError::BadRequest(format!(
                "lb_policy 必须是以下之一: {}",
                valid_policies.join(", ")
            ))
            .into());
        }
    }

    if !entry.lb_weights.is_empty() {
        validate_lb_weights(&entry.lb_weights)?;
    }

    if entry.cache_ttl_seconds > 0 && entry.cache_ttl_seconds < 60 {
        return Err(CoreError::BadRequest("cache_ttl_seconds 最小为 60 秒".to_string()).into());
    }

    if let Some(ref url) = entry.health_webhook_url {
        validate_webhook_url(url)?;
    }

    // 清理空字符串 Option 字段，避免 Some("") 导致条件头等逻辑误判
    let mut entry = entry;
    if entry.conditional_header_name.as_deref() == Some("") {
        entry.conditional_header_name = None;
    }
    if entry.conditional_header_value.as_deref() == Some("") {
        entry.conditional_header_value = None;
    }

    routes_dao::insert(&state.db, &entry).await?;
    state
        .shared
        .routes
        .insert(entry.domain.clone(), entry.clone());
    sync_cache_policy(&state.shared, &entry);
    sync_canary_weight(&state.shared, &entry);

    state
        .rebuild_rule_group_checker_for_domain(&entry.domain)
        .await;

    state
        .audit(
            "route_create",
            &entry.domain,
            &serde_json::to_string(&serde_json::json!({"route_type": entry.route_type}))
                .unwrap_or_default(),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    put,
    path = "/api/routes",
    request_body = UpdateRouteRequest,
    params(DomainQuery),
    responses(
        (status = 200, description = "更新路由规则成功"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn update(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DomainQuery>,
    RealIp(ip): RealIp,
    Json(req): Json<UpdateRouteRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = query.domain;

    let mut entry = state
        .shared
        .routes
        .get(&domain)
        .map(|r| r.value().clone())
        .ok_or_else(|| CoreError::NotFound(format!("路由不存在: {}", domain)))?;

    // Docker 自动发现的路由禁止修改 upstream（由容器 label 控制）
    if entry.source == "docker" && req.upstream.is_some() {
        return Err(CoreError::BadRequest(
            "Docker 自动发现的路由不允许修改 upstream，请修改容器 label".to_string(),
        )
        .into());
    }

    if let Some(ref v) = req.route_type {
        validate_route_type(v)?;
        entry.route_type = v.clone();
    }
    if let Some(ref upstream) = req.upstream {
        validate_upstream(upstream).map_err(CoreError::InvalidUpstream)?;
        entry.upstream = upstream.clone();
    }
    if let Some(ref v) = req.forward_scheme {
        if !v.is_empty() && v != "http" && v != "https" {
            return Err(
                CoreError::BadRequest("forward_scheme 必须是 http 或 https".to_string()).into(),
            );
        }
        entry.forward_scheme = if v.is_empty() { None } else { Some(v.clone()) };
    }
    if let Some(ref v) = req.forward_domain {
        entry.forward_domain = Some(v.clone());
    }
    // 先构建变更详情（在 req 被消费之前）
    let update_detail = build_route_update_detail(&req);

    if let Some(v) = req.redirect_status_code {
        let valid_codes: &[u16] = &[300, 301, 302, 303, 304, 307, 308];
        if !valid_codes.contains(&v) {
            return Err(CoreError::BadRequest(format!(
                "redirect_status_code 必须是以下之一: {}",
                valid_codes
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .into());
        }
        entry.redirect_status_code = v;
    }
    if let Some(v) = req.preserve_path {
        entry.preserve_path = v;
    }
    if let Some(ref v) = req.custom_content {
        entry.custom_content = Some(v.clone());
    }
    if let Some(ref v) = req.custom_content_type {
        let valid_content_types = ["inline", "file"];
        if !valid_content_types.contains(&v.as_str()) {
            return Err(CoreError::BadRequest(format!(
                "custom_content_type 必须是以下之一: {}",
                valid_content_types.join(", ")
            ))
            .into());
        }
        entry.custom_content_type = v.clone();
    }
    if let Some(v) = req.custom_status_code {
        entry.custom_status_code = v;
    }
    if let Some(ref v) = req.custom_headers {
        if !v.is_empty() {
            validate_custom_headers(v)?;
        }
        entry.custom_headers = Some(v.clone());
    }
    if let Some(ref v) = req.url_rewrite_pattern {
        if !v.is_empty() {
            validate_url_rewrite(v)?;
        }
        entry.url_rewrite_pattern = Some(v.clone());
    }
    if let Some(ref v) = req.url_rewrite_replacement {
        entry.url_rewrite_replacement = Some(v.clone());
    }
    if let Some(ref v) = req.conditional_header_name {
        entry.conditional_header_name = if v.is_empty() { None } else { Some(v.clone()) };
    }
    if let Some(ref v) = req.conditional_header_value {
        entry.conditional_header_value = if v.is_empty() { None } else { Some(v.clone()) };
    }
    if let Some(v) = req.ssl_enabled {
        entry.ssl_enabled = v;
    }
    if let Some(v) = req.force_https {
        entry.force_https = v;
    }
    if let Some(v) = req.hsts {
        entry.hsts = v;
    }
    if let Some(v) = req.hsts_subdomains {
        entry.hsts_subdomains = v;
    }
    if let Some(v) = req.hsts_preload {
        entry.hsts_preload = v;
    }
    if let Some(v) = req.cache_assets {
        entry.cache_assets = v;
    }
    if let Some(ref v) = req.min_http_version {
        validate_min_http_version(v)?;
        entry.min_http_version = v.clone();
    }
    if let Some(ref v) = req.cert_path {
        match v {
            Some(path) => {
                mellona_core::path_util::validate_cert_path(path).map_err(CoreError::BadRequest)?;
                entry.cert_path = Some(path.clone());
            }
            None => entry.cert_path = None,
        }
    }
    if let Some(ref v) = req.key_path {
        match v {
            Some(path) => {
                mellona_core::path_util::validate_cert_path(path).map_err(CoreError::BadRequest)?;
                entry.key_path = Some(path.clone());
            }
            None => entry.key_path = None,
        }
    }
    if let Some(v) = req.ssl_verify {
        entry.ssl_verify = v;
    }
    if let Some(v) = req.enable_x_content_type_options {
        entry.enable_x_content_type_options = v;
    }
    if let Some(v) = req.enable_x_frame_options {
        entry.enable_x_frame_options = v;
    }
    if let Some(v) = req.enable_referrer_policy {
        entry.enable_referrer_policy = v;
    }
    if let Some(ref v) = req.lb_policy {
        let valid_policies: Vec<&str> = vec!["random", "round_robin", "weighted_random", "ip_hash"];
        if !valid_policies.contains(&v.as_str()) {
            return Err(CoreError::BadRequest(format!(
                "lb_policy 必须是以下之一: {}",
                valid_policies.join(", ")
            ))
            .into());
        }
        entry.lb_policy = v.clone();
    }
    if let Some(ref v) = req.lb_weights {
        if !v.is_empty() {
            validate_lb_weights(v)?;
        }
        entry.lb_weights = v.clone();
    }
    if let Some(v) = req.enabled {
        entry.enabled = v;
    }
    if let Some(ref v) = req.health_webhook_url {
        validate_webhook_url(v)?;
        entry.health_webhook_url = Some(v.clone());
    }
    if let Some(v) = req.cache_ttl_seconds {
        if v > 0 && v < 60 {
            return Err(CoreError::BadRequest("cache_ttl_seconds 最小为 60 秒".to_string()).into());
        }
        entry.cache_ttl_seconds = v;
    }
    if let Some(ref v) = req.cache_path_prefixes {
        entry.cache_path_prefixes = v.clone();
    }
    if let Some(v) = req.ssl_cert_id {
        entry.ssl_cert_id = v;
    }
    if let Some(v) = req.circuit_breaker_enabled {
        entry.circuit_breaker_enabled = v;
    }
    if let Some(v) = req.cb_window_secs {
        if v == 0 {
            return Err(CoreError::BadRequest("cb_window_secs 必须 > 0".to_string()).into());
        }
        entry.cb_window_secs = v;
    }
    if let Some(v) = req.cb_failure_percent {
        if v == 0 || v > 100 {
            return Err(
                CoreError::BadRequest("cb_failure_percent 必须在 1-100 之间".to_string()).into(),
            );
        }
        entry.cb_failure_percent = v;
    }
    if let Some(v) = req.cb_min_requests {
        entry.cb_min_requests = v;
    }
    if let Some(v) = req.cb_recovery_secs {
        entry.cb_recovery_secs = v;
    }
    if let Some(v) = req.slow_start_secs {
        entry.slow_start_secs = v;
    }
    if let Some(v) = req.upstream_timeout_secs {
        entry.upstream_timeout_secs = v;
    }
    if let Some(v) = req.multi_backend {
        entry.multi_backend = v;
    }
    if let Some(v) = req.grpc_enabled {
        entry.grpc_enabled = v;
    }
    if let Some(v) = req.canary_enabled {
        entry.canary_enabled = v;
    }
    if let Some(v) = req.canary_target_index {
        entry.canary_target_index = v;
    }
    if let Some(v) = req.canary_start_percent {
        entry.canary_start_percent = v;
    }
    if let Some(v) = req.canary_end_percent {
        entry.canary_end_percent = v;
    }
    if let Some(v) = req.canary_duration_secs {
        entry.canary_duration_secs = v;
    }
    if let Some(v) = req.canary_status {
        entry.canary_status = v;
    }
    if let Some(v) = req.canary_error_threshold_percent {
        entry.canary_error_threshold_percent = v;
    }
    if let Some(v) = req.canary_min_requests {
        entry.canary_min_requests = v;
    }

    match entry.route_type.as_str() {
        "proxy" => {
            validate_upstream(&entry.upstream).map_err(CoreError::InvalidUpstream)?;
        }
        "redirect" => {
            if entry.forward_domain.as_deref().unwrap_or("").is_empty() {
                return Err(
                    CoreError::BadRequest("重定向主机必须指定 forward_domain".to_string()).into(),
                );
            }
            mellona_core::types::validate_domain(entry.forward_domain.as_deref().unwrap())
                .map_err(|e| CoreError::BadRequest(format!("forward_domain 格式无效: {}", e)))?;
        }
        "custom" => {
            let valid_content_types = ["inline", "file"];
            if !valid_content_types.contains(&entry.custom_content_type.as_str()) {
                return Err(CoreError::BadRequest(format!(
                    "custom_content_type 必须是以下之一: {}",
                    valid_content_types.join(", ")
                ))
                .into());
            }
            if entry.custom_content_type == "inline"
                && entry.custom_content.as_deref().unwrap_or("").is_empty()
            {
                return Err(CoreError::BadRequest(
                    "自定义页面(内联)必须指定 custom_content".to_string(),
                )
                .into());
            }
            if entry.custom_content_type == "file" {
                let file_path = entry.custom_content.as_deref().unwrap_or("");
                if file_path.is_empty() {
                    return Err(CoreError::BadRequest(
                        "自定义页面(文件)必须在 custom_content 中指定文件路径".to_string(),
                    )
                    .into());
                }
                mellona_core::path_util::validate_file_path(file_path)
                    .map_err(CoreError::BadRequest)?;
            }
        }
        _ => {}
    }

    if entry.ssl_enabled {
        // 检查引用的证书是否已被吊销
        if let Some(cert_id) = entry.ssl_cert_id {
            if let Ok(Some(cert)) = certs_dao::get_by_id(&state.db, cert_id).await {
                if cert.revoked {
                    return Err(CoreError::BadRequest(
                        "该证书已被吊销，无法使用。请删除旧证书并重新签发".to_string(),
                    )
                    .into());
                }
            }
        }
        // ssl_enabled=true 但没有手动证书路径时，需要 ACME 邮箱才能自动签发
        if entry.cert_path.is_none() || entry.key_path.is_none() {
            let acme_email = settings_dao::get(&state.db, "acme_email").await?;
            if acme_email.is_empty() {
                return Err(CoreError::BadRequest(
                    "启用 HTTPS 需要配置 ACME 邮箱才能自动签发证书，请先在设置中填写 ACME 邮箱"
                        .to_string(),
                )
                .into());
            }
        }
        if let (Some(cp), Some(kp)) = (&entry.cert_path, &entry.key_path) {
            match mellona_core::SharedState::load_cert(cp, kp) {
                Ok(parsed) => {
                    state.shared.certs.insert(domain.clone(), parsed);
                }
                Err(e) => {
                    tracing::warn!(domain = %domain, error = %e, "路由更新时证书加载失败");
                }
            }
        }
    } else {
        // 取消 HTTPS 时仅从内存移除证书（停止使用），不删除 DB 记录
        // 证书记录保留在 certs 表中，用户可以重新引用
        state.shared.certs.remove(&domain);
    }

    routes_dao::update(&state.db, &domain, &entry).await?;
    state.shared.routes.insert(domain.clone(), entry.clone());
    sync_cache_policy(&state.shared, &entry);
    sync_canary_weight(&state.shared, &entry);

    state.rebuild_rule_group_checker_for_domain(&domain).await;

    state
        .audit("route_update", &domain, &update_detail, &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    delete,
    path = "/api/routes",
    params(DomainQuery),
    responses(
        (status = 200, description = "删除路由规则成功"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn delete(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DomainQuery>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = query.domain;
    routes_dao::delete(&state.db, &domain).await?;
    location_rules_dao::delete_by_domain(&state.db, &domain).await?;
    location_acl_rules_dao::delete_by_domain(&state.db, &domain).await?;
    route_acl_rules_dao::delete_by_domain(&state.db, &domain).await?;
    rule_groups_dao::delete_route_groups_by_domain(&state.db, &domain).await?;
    state.shared.routes.remove(&domain);
    state.shared.certs.remove(&domain);
    state.shared.issue_status.remove(&domain);
    state.shared.domain_rule_groups.remove(&domain);
    state.shared.domain_acl_rules.remove(&domain);
    // 清理该 domain 下所有 location 的 ACL checker
    {
        // 先收集所有现有 route 下的 location id
        let mut existing_location_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();
        for entry in state.shared.routes.iter() {
            for loc in &entry.value().locations {
                existing_location_ids.insert(loc.id);
            }
        }
        // 再收集需要清理的孤立 checker id
        let stale_ids: Vec<i64> = state
            .shared
            .location_acl_checkers
            .iter()
            .filter_map(|entry| {
                let loc_id = *entry.key();
                if !existing_location_ids.contains(&loc_id) {
                    Some(loc_id)
                } else {
                    None
                }
            })
            .collect();
        for id in stale_ids {
            state.shared.location_acl_checkers.remove(&id);
        }
    }
    state
        .shared
        .cache_policies
        .remove(&mellona_core::cache::make_policy_key(&domain, ""));
    state.shared.canary_weights.remove(&domain);

    state
        .audit("route_delete", &domain, "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

// ── 金丝雀发布 API ──────────────────────────────────────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CanaryStartRequest {
    /// 目标后端索引（0-based）
    pub target_index: u32,
    /// 起始权重百分比（0-100，默认 5）
    #[serde(default)]
    pub start_percent: Option<u32>,
    /// 目标权重百分比（0-100，默认 100）
    #[serde(default)]
    pub end_percent: Option<u32>,
    /// 渐进持续时间（秒，默认 600）
    #[serde(default)]
    pub duration_secs: Option<u64>,
    /// 错误率阈值百分比（0-100，默认 5，即 5% 错误率触发回滚）
    #[serde(default)]
    pub error_threshold_percent: Option<u32>,
    /// 最少请求数（低于此数不评估错误率，默认 3）
    #[serde(default)]
    pub min_requests: Option<u32>,
}

/// 启动金丝雀发布
#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/routes/{domain}/canary/start",
    responses(
        (status = 200, description = "金丝雀发布已启动"),
        (status = 400, description = "参数错误"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn canary_start(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(domain): axum::extract::Path<String>,
    RealIp(ip): RealIp,
    Json(req): Json<CanaryStartRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut entry = state
        .shared
        .routes
        .get(&domain)
        .map(|r| r.value().clone())
        .ok_or_else(|| CoreError::NotFound(format!("路由不存在: {}", domain)))?;

    if entry.route_type != "proxy" {
        return Err(CoreError::BadRequest("金丝雀发布仅支持代理类型路由".to_string()).into());
    }

    // IP Hash 策略与金丝雀不兼容：同一客户端始终路由到同一后端，权重调制无效
    if entry.lb_policy == "ip_hash" {
        return Err(CoreError::BadRequest(
            "IP Hash 策略不支持金丝雀发布，请切换为 round_robin 或 weighted_random".to_string(),
        )
        .into());
    }

    let targets = mellona_core::load_balance::parse_upstreams(&entry.upstream);
    if targets.len() < 2 {
        return Err(CoreError::BadRequest("金丝雀发布需要至少两个后端目标".to_string()).into());
    }
    if req.target_index as usize >= targets.len() {
        return Err(CoreError::BadRequest(format!(
            "target_index {} 超出范围（0-{}）",
            req.target_index,
            targets.len() - 1
        ))
        .into());
    }

    let start_percent = req.start_percent.unwrap_or(5);
    let end_percent = req.end_percent.unwrap_or(100);
    let duration_secs = req.duration_secs.unwrap_or(600);

    if start_percent > end_percent {
        return Err(CoreError::BadRequest("start_percent 不能大于 end_percent".to_string()).into());
    }
    if start_percent == 0 {
        return Err(CoreError::BadRequest("start_percent 必须 > 0".to_string()).into());
    }
    if duration_secs == 0 {
        return Err(CoreError::BadRequest("duration_secs 必须 > 0".to_string()).into());
    }

    entry.canary_enabled = true;
    entry.canary_target_index = req.target_index;
    entry.canary_start_percent = start_percent;
    entry.canary_end_percent = end_percent;
    entry.canary_duration_secs = duration_secs;
    entry.canary_status = "running".to_string();
    entry.canary_error_threshold_percent = req.error_threshold_percent.unwrap_or(5);
    entry.canary_min_requests = req.min_requests.unwrap_or(3);

    routes_dao::update(&state.db, &domain, &entry).await?;
    state.shared.routes.insert(domain.clone(), entry.clone());
    sync_canary_weight(&state.shared, &entry);

    let detail = serde_json::to_string(&serde_json::json!({
        "target_index": req.target_index,
        "start_percent": start_percent,
        "end_percent": end_percent,
        "duration_secs": duration_secs,
    }))
    .unwrap_or_default();

    state
        .audit("canary_start", &domain, &detail, &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true, "status": "running"})))
}

/// 停止金丝雀发布（保留当前权重，不回滚）
#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/routes/{domain}/canary/stop",
    responses(
        (status = 200, description = "金丝雀发布已停止"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn canary_stop(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(domain): axum::extract::Path<String>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut entry = state
        .shared
        .routes
        .get(&domain)
        .map(|r| r.value().clone())
        .ok_or_else(|| CoreError::NotFound(format!("路由不存在: {}", domain)))?;

    if entry.canary_status != "running" {
        return Err(CoreError::BadRequest("金丝雀发布未在运行中".to_string()).into());
    }

    entry.canary_status = "completed".to_string();
    routes_dao::update(&state.db, &domain, &entry).await?;
    state.shared.routes.insert(domain.clone(), entry.clone());
    sync_canary_weight(&state.shared, &entry);

    state
        .audit("canary_stop", &domain, "手动停止", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true, "status": "completed"})))
}

/// 回滚金丝雀发布（移除金丝雀权重，恢复均匀分配）
#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/routes/{domain}/canary/rollback",
    responses(
        (status = 200, description = "金丝雀发布已回滚"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn canary_rollback(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(domain): axum::extract::Path<String>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut entry = state
        .shared
        .routes
        .get(&domain)
        .map(|r| r.value().clone())
        .ok_or_else(|| CoreError::NotFound(format!("路由不存在: {}", domain)))?;

    if entry.canary_status != "running" && entry.canary_status != "completed" {
        return Err(
            CoreError::BadRequest("金丝雀发布未在运行中或已完成，无法回滚".to_string()).into(),
        );
    }

    entry.canary_status = "rolled_back".to_string();
    entry.canary_enabled = false;
    routes_dao::update(&state.db, &domain, &entry).await?;
    state.shared.routes.insert(domain.clone(), entry.clone());
    sync_canary_weight(&state.shared, &entry);

    state
        .audit("canary_rollback", &domain, "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true, "status": "rolled_back"})))
}

/// 查询金丝雀发布状态
#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/routes/{domain}/canary/status",
    responses(
        (status = 200, description = "金丝雀发布状态"),
        (status = 404, description = "域名不存在")
    )
))]
pub async fn canary_status(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(domain): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let entry = state
        .shared
        .routes
        .get(&domain)
        .map(|r| r.value().clone())
        .ok_or_else(|| CoreError::NotFound(format!("路由不存在: {}", domain)))?;

    let current_weight = if entry.canary_enabled && entry.canary_status == "running" {
        state
            .shared
            .canary_weights
            .get(&domain)
            .map(|gw| (gw.current_weight() * 100.0) as u32)
            .unwrap_or(0)
    } else {
        0
    };

    let is_complete = if entry.canary_enabled && entry.canary_status == "running" {
        state
            .shared
            .canary_weights
            .get(&domain)
            .map(|gw| gw.is_complete())
            .unwrap_or(false)
    } else {
        false
    };

    // 获取金丝雀目标的当前错误率
    let target_error_rate = if entry.canary_enabled && entry.canary_status == "running" {
        let targets = mellona_core::load_balance::parse_upstreams(&entry.upstream);
        if let Some(target_str) = targets.get(entry.canary_target_index as usize) {
            let cb_key = format!("{}|{}", domain, target_str);
            state
                .shared
                .circuit_breakers
                .get(&cb_key)
                .map(|b| {
                    let (total, success_rate) = b.window_stats();
                    json!({
                        "total_requests": total,
                        "error_rate_percent": ((1.0 - success_rate) * 100.0) as u32,
                    })
                })
                .unwrap_or(json!({"total_requests": 0, "error_rate_percent": 0}))
        } else {
            json!({"total_requests": 0, "error_rate_percent": 0})
        }
    } else {
        json!({"total_requests": 0, "error_rate_percent": 0})
    };

    Ok(Json(json!({
        "domain": domain,
        "canary_enabled": entry.canary_enabled,
        "canary_status": entry.canary_status,
        "target_index": entry.canary_target_index,
        "start_percent": entry.canary_start_percent,
        "end_percent": entry.canary_end_percent,
        "duration_secs": entry.canary_duration_secs,
        "error_threshold_percent": entry.canary_error_threshold_percent,
        "min_requests": entry.canary_min_requests,
        "current_weight_percent": current_weight,
        "is_complete": is_complete,
        "target_error_rate": target_error_rate,
    })))
}

/// 声明式路由配置请求
#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclareRoutesRequest {
    /// 路由列表
    pub routes: Vec<DeclareRouteItem>,
}

/// 声明式 Location 规则
#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclareLocationItem {
    /// 路径匹配模式
    pub path_pattern: String,
    /// prefix（前缀匹配）或 exact（精确匹配），默认 prefix
    #[serde(default = "declare_default_match_type")]
    pub match_type: String,
    /// redirect / proxy / rewrite
    pub action: String,
    /// redirect 动作：重定向目标 URL
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// redirect 动作：状态码 301/302/307/308，默认 301
    #[serde(default = "declare_default_redirect_status")]
    pub redirect_status: u16,
    /// proxy 动作：转发到不同的上游地址
    #[serde(default)]
    pub upstream: Option<String>,
    /// rewrite 动作：正则表达式
    #[serde(default)]
    pub rewrite_pattern: Option<String>,
    /// rewrite 动作：替换字符串
    #[serde(default)]
    pub rewrite_replacement: Option<String>,
    #[serde(default = "declare_default_true")]
    pub enabled: bool,
    /// 优先级，数值越大越先匹配，默认 0
    #[serde(default)]
    pub priority: i32,
}

fn declare_default_match_type() -> String {
    "prefix".to_string()
}
fn declare_default_redirect_status() -> u16 {
    301
}
fn declare_default_true() -> bool {
    true
}

/// 单条声明式路由
#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct DeclareRouteItem {
    /// 域名（支持 `***` 预留字段，导入时由用户替换）
    pub domain: String,
    /// 路由类型：proxy（默认）/ redirect / custom
    #[serde(default = "default_route_type")]
    pub route_type: String,
    /// proxy 类型：上游地址（支持 `***` 预留字段）
    /// 格式：http://host:port 或直接 host:port（配合 scheme/port 使用）
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_declare_scheme")]
    pub scheme: Option<String>,
    /// redirect 类型：转发协议
    #[serde(default)]
    pub forward_scheme: Option<String>,
    /// redirect 类型：转发域名（支持 `***` 预留字段）
    #[serde(default)]
    pub forward_domain: Option<String>,
    /// redirect 类型：状态码，默认 301
    #[serde(default = "default_redirect_status_code")]
    pub redirect_status_code: Option<u16>,
    /// redirect 类型：是否保留路径，默认 true
    #[serde(default = "default_true_val")]
    pub preserve_path: Option<bool>,
    /// custom 类型：自定义内容（支持 `***` 预留字段）
    #[serde(default)]
    pub custom_content: Option<String>,
    /// custom 类型：内容类型 inline/file，默认 inline
    #[serde(default = "default_custom_content_type")]
    pub custom_content_type: Option<String>,
    /// custom 类型：HTTP 状态码，默认 200
    #[serde(default)]
    pub custom_status_code: Option<u16>,
    /// custom 类型：自定义响应头 JSON
    #[serde(default)]
    pub custom_headers: Option<String>,
    /// SSL 相关
    #[serde(default)]
    pub ssl_enabled: Option<bool>,
    #[serde(default)]
    pub force_https: Option<bool>,
    #[serde(default)]
    pub hsts: Option<bool>,
    #[serde(default)]
    pub ssl_verify: Option<bool>,
    /// 负载均衡策略
    #[serde(default)]
    pub lb_policy: Option<String>,
    #[serde(default)]
    pub grpc_enabled: Option<bool>,
    #[serde(default = "default_true_val")]
    pub enabled: Option<bool>,
    /// URL 重写规则
    #[serde(default)]
    pub url_rewrite_pattern: Option<String>,
    #[serde(default)]
    pub url_rewrite_replacement: Option<String>,
    /// 条件头匹配
    #[serde(default)]
    pub conditional_header_name: Option<String>,
    #[serde(default)]
    pub conditional_header_value: Option<String>,
    /// 上游超时（秒）
    #[serde(default)]
    pub upstream_timeout_secs: Option<u32>,
    /// 缓存配置
    #[serde(default)]
    pub cache_assets: Option<bool>,
    #[serde(default)]
    pub cache_ttl_seconds: Option<u32>,
    #[serde(default)]
    pub cache_path_prefixes: Option<Vec<String>>,
    /// Location 规则列表
    #[serde(default)]
    pub locations: Vec<DeclareLocationItem>,
}

fn default_route_type() -> String {
    "proxy".to_string()
}
fn default_redirect_status_code() -> Option<u16> {
    Some(301)
}
fn default_custom_content_type() -> Option<String> {
    Some("inline".to_string())
}
fn default_declare_scheme() -> Option<String> {
    Some("http".to_string())
}
fn default_true_val() -> Option<bool> {
    Some(true)
}

/// 声明式路由配置：批量创建/更新路由
/// 与 Docker 自动发现配合，source 标记为 "declarative"
#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/routes/declare",
    responses(
        (status = 200, description = "声明式路由配置已应用"),
        (status = 400, description = "参数错误")
    )
))]
pub async fn declare_routes(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DeclareRoutesRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut created = 0u32;
    let mut updated = 0u32;
    let mut errors = Vec::new();

    for item in req.routes {
        let route_type = item.route_type.as_str();

        // 构造 upstream（仅 proxy 类型需要）
        let upstream = match route_type {
            "proxy" => {
                let upstream_val = match &item.upstream {
                    Some(u) => u.clone(),
                    None => {
                        errors.push(
                            json!({"domain": item.domain, "error": "proxy 类型必须提供 upstream"}),
                        );
                        continue;
                    }
                };
                let upstream = if upstream_val.contains("://") {
                    upstream_val
                } else {
                    let scheme = item.scheme.as_deref().unwrap_or("http");
                    let port = item.port.unwrap_or(80);
                    format!("{}://{}:{}", scheme, upstream_val, port)
                };
                if let Err(e) = validate_upstream(&upstream) {
                    errors.push(json!({"domain": item.domain, "error": e}));
                    continue;
                }
                upstream
            }
            "redirect" => String::new(), // redirect 不使用 upstream
            "custom" => String::new(),   // custom 不使用 upstream
            other => {
                errors.push(
                    json!({"domain": item.domain, "error": format!("不支持的路由类型: {}", other)}),
                );
                continue;
            }
        };

        // redirect 类型校验
        if route_type == "redirect"
            && item.forward_domain.is_none()
            && item.forward_scheme.is_none()
        {
            errors.push(json!({"domain": item.domain, "error": "redirect 类型必须提供 forward_domain 或 forward_scheme"}));
            continue;
        }

        // custom 类型校验
        if route_type == "custom" && item.custom_content.is_none() {
            errors.push(
                json!({"domain": item.domain, "error": "custom 类型必须提供 custom_content"}),
            );
            continue;
        }

        let existing = state.shared.routes.get(&item.domain);

        let entry = RouteEntry {
            domain: item.domain.clone(),
            route_type: route_type.to_string(),
            upstream,
            forward_scheme: item.forward_scheme.clone(),
            forward_domain: item.forward_domain.clone(),
            redirect_status_code: item.redirect_status_code.unwrap_or(301),
            preserve_path: item.preserve_path.unwrap_or(true),
            custom_content: item.custom_content.clone(),
            custom_content_type: item
                .custom_content_type
                .clone()
                .unwrap_or_else(|| "inline".to_string()),
            custom_status_code: item.custom_status_code.unwrap_or(0),
            custom_headers: item.custom_headers.clone(),
            url_rewrite_pattern: item.url_rewrite_pattern.clone(),
            url_rewrite_replacement: item.url_rewrite_replacement.clone(),
            conditional_header_name: item.conditional_header_name.clone(),
            conditional_header_value: item.conditional_header_value.clone(),
            ssl_enabled: item.ssl_enabled.unwrap_or(false),
            force_https: item.force_https.unwrap_or(false),
            hsts: item.hsts.unwrap_or(false),
            hsts_subdomains: false,
            hsts_preload: false,
            cache_assets: item.cache_assets.unwrap_or(false),
            cache_ttl_seconds: item.cache_ttl_seconds.unwrap_or(0),
            cache_path_prefixes: item.cache_path_prefixes.clone().unwrap_or_default(),
            min_http_version: "1.1".to_string(),
            cert_path: None,
            key_path: None,
            ssl_cert_id: None,
            ssl_verify: item.ssl_verify.unwrap_or(true),
            enable_x_content_type_options: true,
            enable_x_frame_options: true,
            enable_referrer_policy: true,
            lb_policy: item
                .lb_policy
                .clone()
                .unwrap_or_else(|| "random".to_string()),
            lb_weights: String::new(),
            enabled: item.enabled.unwrap_or(true),
            health_webhook_url: None,
            circuit_breaker_enabled: true,
            cb_window_secs: 30,
            cb_failure_percent: 50,
            cb_min_requests: 5,
            cb_recovery_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 10,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
            upstream_timeout_secs: item.upstream_timeout_secs.unwrap_or(0),
            multi_backend: false,
            grpc_enabled: item.grpc_enabled.unwrap_or(false),
            canary_enabled: false,
            canary_target_index: 0,
            canary_start_percent: 5,
            canary_end_percent: 100,
            canary_duration_secs: 600,
            canary_status: "idle".to_string(),
            canary_error_threshold_percent: 5,
            canary_min_requests: 3,
            source: "declarative".to_string(),
            docker_container_id: None,
            locations: vec![], // Location 规则单独处理
        };

        if let Some(existing) = existing {
            // 更新已有路由（只更新声明式传入的字段，保留用户自定义的 SSL 证书/金丝雀等）
            let mut updated_entry = existing.value().clone();
            updated_entry.route_type = entry.route_type;
            updated_entry.upstream = entry.upstream;
            updated_entry.forward_scheme = entry.forward_scheme;
            updated_entry.forward_domain = entry.forward_domain;
            updated_entry.redirect_status_code = entry.redirect_status_code;
            updated_entry.preserve_path = entry.preserve_path;
            updated_entry.custom_content = entry.custom_content;
            updated_entry.custom_content_type = entry.custom_content_type;
            updated_entry.custom_status_code = entry.custom_status_code;
            updated_entry.custom_headers = entry.custom_headers;
            updated_entry.url_rewrite_pattern = entry.url_rewrite_pattern;
            updated_entry.url_rewrite_replacement = entry.url_rewrite_replacement;
            updated_entry.conditional_header_name = entry.conditional_header_name;
            updated_entry.conditional_header_value = entry.conditional_header_value;
            updated_entry.ssl_enabled = entry.ssl_enabled;
            updated_entry.force_https = entry.force_https;
            updated_entry.hsts = entry.hsts;
            updated_entry.ssl_verify = entry.ssl_verify;
            updated_entry.lb_policy = entry.lb_policy;
            updated_entry.grpc_enabled = entry.grpc_enabled;
            updated_entry.enabled = entry.enabled;
            updated_entry.upstream_timeout_secs = entry.upstream_timeout_secs;
            updated_entry.cache_assets = entry.cache_assets;
            updated_entry.cache_ttl_seconds = entry.cache_ttl_seconds;
            updated_entry.cache_path_prefixes = entry.cache_path_prefixes;
            updated_entry.source = "declarative".to_string();

            match routes_dao::update(&state.db, &item.domain, &updated_entry).await {
                Ok(_) => {
                    sync_cache_policy(&state.shared, &updated_entry);
                    sync_canary_weight(&state.shared, &updated_entry);
                    drop(existing);
                    state
                        .shared
                        .routes
                        .insert(item.domain.clone(), updated_entry);
                    updated += 1;
                }
                Err(e) => {
                    errors.push(json!({"domain": item.domain, "error": e.to_string()}));
                }
            }
        } else {
            match routes_dao::insert(&state.db, &entry).await {
                Ok(_) => {
                    sync_cache_policy(&state.shared, &entry);
                    state.shared.routes.insert(item.domain.clone(), entry);
                    created += 1;
                }
                Err(e) => {
                    errors.push(json!({"domain": item.domain, "error": e.to_string()}));
                }
            }
        }

        // 处理 Location 规则
        if !item.locations.is_empty() {
            // 先删除该域名下所有已有的 Location 规则（声明式配置采用全量替换策略）
            location_rules_dao::delete_by_domain(&state.db, &item.domain)
                .await
                .ok();

            for loc_item in &item.locations {
                let loc_rule = LocationRule {
                    id: 0, // 新建时由数据库分配
                    domain: item.domain.clone(),
                    path_pattern: loc_item.path_pattern.clone(),
                    match_type: loc_item.match_type.clone(),
                    action: loc_item.action.clone(),
                    redirect_url: loc_item.redirect_url.clone(),
                    redirect_status: loc_item.redirect_status,
                    upstream: loc_item.upstream.clone(),
                    rewrite_pattern: loc_item.rewrite_pattern.clone(),
                    rewrite_replacement: loc_item.rewrite_replacement.clone(),
                    enabled: loc_item.enabled,
                    priority: loc_item.priority,
                    acl_overrides: None,
                    group_overrides: None,
                    cache_enabled: None,
                    cache_ttl_seconds: None,
                    created_at: None,
                    updated_at: None,
                };

                match location_rules_dao::insert(&state.db, &loc_rule).await {
                    Ok(_) => {}
                    Err(e) => {
                        errors.push(json!({
                            "domain": item.domain,
                            "location": loc_item.path_pattern,
                            "error": e.to_string()
                        }));
                    }
                }
            }

            // 刷新内存中的 Location 规则缓存
            state.reload_location_rules(&item.domain).await;
        }
    }

    // 声明式路由配置事件（通过 state.audit 统一处理审计+通知）
    state
        .audit(
            "route_declare",
            "system",
            &format!("声明式路由配置：创建 {} 条，更新 {} 条", created, updated),
            "",
        )
        .await;

    Ok(Json(json!({
        "created": created,
        "updated": updated,
        "errors": errors,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_webhook_url_at_sign_bypass() {
        // V1: @ 符号注入应被拦截
        let result = validate_webhook_url("http://evil.com@127.0.0.1/");
        assert!(result.is_err(), "@ 符号绕过应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_ipv6_bracket_bypass() {
        // V2: IPv6 方括号应被拦截
        let result = validate_webhook_url("http://[::1]/");
        assert!(result.is_err(), "IPv6 回环地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_ipv6_mapped_ipv4() {
        // V3: IPv6 映射 IPv4 内网地址应被拦截
        let result = validate_webhook_url("http://[::ffff:10.0.0.1]/");
        assert!(result.is_err(), "IPv6 映射 IPv4 内网地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_ipv6_ula() {
        // V4: IPv6 ULA 地址应被拦截
        let result = validate_webhook_url("http://[fc00::1]/");
        assert!(result.is_err(), "IPv6 ULA 地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_ipv6_link_local() {
        // V4: IPv6 链路本地地址应被拦截
        let result = validate_webhook_url("http://[fe80::1]/");
        assert!(result.is_err(), "IPv6 链路本地地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_cgn() {
        // V7: CGN 地址应被拦截
        let result = validate_webhook_url("http://100.64.0.1/");
        assert!(result.is_err(), "CGN 地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_public_ip_allowed() {
        // 公网 IP 应通过
        let result = validate_webhook_url("http://8.8.8.8/");
        assert!(result.is_ok(), "公网 IP 应通过");
    }

    #[test]
    fn test_validate_webhook_url_domain_allowed() {
        // 域名应通过
        let result = validate_webhook_url("http://example.com/");
        assert!(result.is_ok(), "域名应通过");
    }

    #[test]
    fn test_validate_webhook_url_empty_allowed() {
        // 空 URL 应通过（可选字段）
        let result = validate_webhook_url("");
        assert!(result.is_ok(), "空 URL 应通过");
    }

    #[test]
    fn test_is_private_host_ipv4_loopback() {
        assert!(is_private_host("127.0.0.1"));
    }

    #[test]
    fn test_is_private_host_ipv4_private() {
        assert!(is_private_host("10.0.0.1"));
        assert!(is_private_host("172.16.0.1"));
        assert!(is_private_host("192.168.1.1"));
    }

    #[test]
    fn test_is_private_host_ipv4_cgn() {
        assert!(is_private_host("100.64.0.1"));
        assert!(is_private_host("100.127.255.255"));
        assert!(!is_private_host("100.63.255.255"));
        assert!(!is_private_host("100.128.0.0"));
    }

    #[test]
    fn test_is_private_host_ipv6_mapped_ipv4() {
        assert!(is_private_host("::ffff:10.0.0.1"));
        assert!(is_private_host("::ffff:127.0.0.1"));
        assert!(!is_private_host("::ffff:8.8.8.8"));
    }

    #[test]
    fn test_is_private_host_ipv6_ula() {
        assert!(is_private_host("fc00::1"));
        assert!(is_private_host("fd00::1"));
    }

    #[test]
    fn test_is_private_host_ipv6_link_local() {
        assert!(is_private_host("fe80::1"));
    }

    #[test]
    fn test_is_private_host_localhost() {
        assert!(is_private_host("localhost"));
        assert!(is_private_host("test.local"));
        assert!(is_private_host("test.internal"));
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_validate_webhook_url_port_filtering() {
        // 非标准端口上的内网地址仍应被拦截
        let result = validate_webhook_url("http://10.0.0.1:8080/");
        assert!(result.is_err(), "非标准端口的内网地址应被拦截");

        // 公网 IP + 非标准端口应通过
        let result = validate_webhook_url("http://8.8.8.8:8080/");
        assert!(result.is_ok(), "公网 IP + 非标准端口应通过");
    }

    #[test]
    fn test_validate_webhook_url_https_scheme() {
        // HTTPS URL 应正常处理
        let result = validate_webhook_url("https://example.com/webhook");
        assert!(result.is_ok(), "HTTPS 域名应通过");

        let result = validate_webhook_url("https://127.0.0.1/");
        assert!(result.is_err(), "HTTPS 内网地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_at_sign_variants() {
        // @ 符号的各种变体
        let result = validate_webhook_url("http://user:pass@127.0.0.1/");
        assert!(result.is_err(), "带凭证的 @ 绕过应被拦截");

        let result = validate_webhook_url("http://evil.com@10.0.0.1/");
        assert!(result.is_err(), "域名@内网IP应被拦截");
    }

    #[test]
    fn test_validate_webhook_url_dns_rebinding_pattern() {
        // DNS rebinding：域名本身不是私有的，但解析后可能指向内网
        // 当前实现只检查 URL 字面值，不进行 DNS 解析
        // 域名形式应通过（DNS rebinding 需运行时防护）
        let result = validate_webhook_url("http://rebinding.attacker.com/");
        assert!(
            result.is_ok(),
            "域名形式应通过（DNS rebinding 需运行时防护）"
        );
    }

    #[test]
    fn test_validate_webhook_url_https_downgrade_at_sign() {
        // @ 符号注入模拟 HTTPS 降级
        let result = validate_webhook_url("https://evil.com@127.0.0.1/");
        assert!(result.is_err(), "HTTPS @ 注入应被拦截");
    }

    #[test]
    fn test_is_private_host_ipv4_broadcast() {
        // 广播地址
        assert!(is_private_host("255.255.255.255"));
    }

    #[test]
    fn test_is_private_host_ipv4_zero() {
        // 0.0.0.0
        assert!(is_private_host("0.0.0.0"));
    }

    #[test]
    fn test_is_private_host_ipv6_loopback() {
        assert!(is_private_host("::1"));
    }

    #[test]
    fn test_is_private_host_ipv6_multicast() {
        assert!(is_private_host("ff00::1"));
    }

    #[test]
    fn test_is_private_host_public_domain() {
        assert!(!is_private_host("example.com"));
        assert!(!is_private_host("google.com"));
    }
}
