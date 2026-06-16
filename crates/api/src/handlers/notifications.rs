use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use mellona_core::EncryptedCredential;
use mellona_core::types::{NotificationChannelType, NotificationEventType};
use mellona_db::dao::notifications_dao;
use serde::Deserialize;

use crate::AppState;
use crate::notifications;

// ==================== 渠道 ====================

pub async fn list_channels(State(state): State<std::sync::Arc<AppState>>) -> impl IntoResponse {
    match notifications_dao::list_channels(&state.db).await {
        Ok(channels) => {
            // 返回前清除加密凭证，避免前端回显
            let channels: Vec<serde_json::Value> = channels
                .into_iter()
                .map(|ch| {
                    let mut val = serde_json::to_value(&ch).unwrap_or_default();
                    if let Some(config) = val.get_mut("config") {
                        if let Some(config_str) = config.as_str() {
                            if let Ok(mut parsed) =
                                serde_json::from_str::<serde_json::Value>(config_str)
                            {
                                let mut changed = false;
                                // 清除 webhook secret
                                if let Some(secret) = parsed.get("secret").and_then(|v| v.as_str())
                                {
                                    if EncryptedCredential::is_encrypted(secret) {
                                        parsed["secret"] = serde_json::Value::String(String::new());
                                        changed = true;
                                    }
                                }
                                // 清除 email smtp_password
                                if let Some(password) =
                                    parsed.get("smtp_password").and_then(|v| v.as_str())
                                {
                                    if EncryptedCredential::is_encrypted(password) {
                                        parsed["smtp_password"] =
                                            serde_json::Value::String(String::new());
                                        changed = true;
                                    }
                                }
                                if changed {
                                    *config = serde_json::Value::String(
                                        serde_json::to_string(&parsed).unwrap_or_default(),
                                    );
                                }
                            }
                        }
                    }
                    val
                })
                .collect();
            (StatusCode::OK, Json(channels)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateChannelReq {
    pub name: String,
    pub channel_type: String,
    pub config: String,
    pub enabled: Option<bool>,
}

pub async fn create_channel(
    State(state): State<std::sync::Arc<AppState>>,
    Json(req): Json<CreateChannelReq>,
) -> impl IntoResponse {
    let channel_type = match req.channel_type.as_str() {
        "email" => NotificationChannelType::Email,
        "webhook" => NotificationChannelType::Webhook,
        _ => return (StatusCode::BAD_REQUEST, "无效的渠道类型").into_response(),
    };

    if serde_json::from_str::<serde_json::Value>(&req.config).is_err() {
        return (StatusCode::BAD_REQUEST, "config 不是合法的 JSON").into_response();
    }

    if channel_type == NotificationChannelType::Webhook {
        if let Err(msg) = validate_webhook_config(&req.config) {
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
    }

    let config = match encrypt_sensitive_fields(&req.config, &channel_type) {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    match notifications_dao::create_channel(
        &state.db,
        &req.name,
        &channel_type,
        &config,
        req.enabled.unwrap_or(true),
    )
    .await
    {
        Ok(id) => (StatusCode::OK, Json(serde_json::json!({"id": id}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

#[derive(Deserialize)]
pub struct UpdateChannelReq {
    pub name: String,
    pub channel_type: String,
    pub config: String,
    pub enabled: Option<bool>,
}

pub async fn update_channel(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateChannelReq>,
) -> impl IntoResponse {
    let channel_type = match req.channel_type.as_str() {
        "email" => NotificationChannelType::Email,
        "webhook" => NotificationChannelType::Webhook,
        _ => return (StatusCode::BAD_REQUEST, "无效的渠道类型").into_response(),
    };

    if serde_json::from_str::<serde_json::Value>(&req.config).is_err() {
        return (StatusCode::BAD_REQUEST, "config 不是合法的 JSON").into_response();
    }

    if channel_type == NotificationChannelType::Webhook {
        if let Err(msg) = validate_webhook_config(&req.config) {
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
    }

    let config = {
        // 获取现有渠道，用于保留未修改的敏感字段
        let existing = match notifications_dao::get_channel(&state.db, id).await {
            Ok(ch) => ch,
            Err(e) => return (StatusCode::NOT_FOUND, Json(e.to_string())).into_response(),
        };
        let mut parsed: serde_json::Value = serde_json::from_str(&req.config)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("config 解析失败: {}", e)))
            .unwrap_or_default();

        // 如果前端传来的敏感字段为空，保留数据库中的原值
        if let Ok(old_cfg) = serde_json::from_str::<serde_json::Value>(&existing.config) {
            match channel_type {
                NotificationChannelType::Webhook => {
                    let incoming = parsed.get("secret").and_then(|v| v.as_str()).unwrap_or("");
                    if incoming.is_empty() {
                        if let Some(old) = old_cfg.get("secret").and_then(|v| v.as_str()) {
                            parsed["secret"] = serde_json::Value::String(old.to_string());
                        }
                    }
                }
                NotificationChannelType::Email => {
                    let incoming = parsed
                        .get("smtp_password")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if incoming.is_empty() {
                        if let Some(old) = old_cfg.get("smtp_password").and_then(|v| v.as_str()) {
                            parsed["smtp_password"] = serde_json::Value::String(old.to_string());
                        }
                    }
                }
            }
        }

        match encrypt_sensitive_fields(
            &serde_json::to_string(&parsed).unwrap_or_default(),
            &channel_type,
        ) {
            Ok(c) => c,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    };

    match notifications_dao::update_channel(
        &state.db,
        id,
        &req.name,
        &channel_type,
        &config,
        req.enabled.unwrap_or(true),
    )
    .await
    {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

pub async fn delete_channel(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match notifications_dao::delete_channel(&state.db, id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

pub async fn test_channel(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let channel = match notifications_dao::get_channel(&state.db, id).await {
        Ok(c) => c,
        Err(e) => return (StatusCode::NOT_FOUND, Json(e.to_string())).into_response(),
    };

    match notifications::send_test_notification(&channel).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

// ==================== 规则 ====================

pub async fn list_rules(State(state): State<std::sync::Arc<AppState>>) -> impl IntoResponse {
    match notifications_dao::list_rules(&state.db).await {
        Ok(rules) => (StatusCode::OK, Json(rules)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateRuleReq {
    pub name: String,
    pub event_type: String,
    pub channel_id: i64,
    pub enabled: Option<bool>,
    pub debounce_secs: Option<u64>,
}

pub async fn create_rule(
    State(state): State<std::sync::Arc<AppState>>,
    Json(req): Json<CreateRuleReq>,
) -> impl IntoResponse {
    // 验证 event_type 是否在已知事件类型列表中
    let all_events = NotificationEventType::all();
    let valid_events: Vec<&str> = all_events.iter().map(|e| e.action()).collect();
    if !valid_events.contains(&req.event_type.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            format!("未知的事件类型: {}", req.event_type),
        )
            .into_response();
    }

    // 验证 channel_id 是否存在
    if notifications_dao::get_channel(&state.db, req.channel_id)
        .await
        .is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            format!("通知渠道 {} 不存在", req.channel_id),
        )
            .into_response();
    }

    match notifications_dao::create_rule(
        &state.db,
        &req.name,
        &req.event_type,
        req.channel_id,
        req.enabled.unwrap_or(true),
        req.debounce_secs.unwrap_or(0),
    )
    .await
    {
        Ok(id) => (StatusCode::OK, Json(serde_json::json!({"id": id}))).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UNIQUE constraint") {
                (StatusCode::CONFLICT, "该事件类型和渠道的规则已存在").into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, Json(msg)).into_response()
            }
        }
    }
}

#[derive(Deserialize)]
pub struct UpdateRuleReq {
    pub enabled: Option<bool>,
    pub debounce_secs: Option<u64>,
}

pub async fn update_rule(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateRuleReq>,
) -> impl IntoResponse {
    let existing = match notifications_dao::get_rule(&state.db, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "规则不存在").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    };

    match notifications_dao::update_rule(
        &state.db,
        id,
        req.enabled.unwrap_or(existing.enabled),
        req.debounce_secs.unwrap_or(existing.debounce_secs),
    )
    .await
    {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

pub async fn delete_rule(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match notifications_dao::delete_rule(&state.db, id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

// ==================== 事件类型列表 ====================

pub async fn list_event_types() -> impl IntoResponse {
    let events: Vec<serde_json::Value> = NotificationEventType::all()
        .iter()
        .map(|e| {
            serde_json::json!({
                "name": e.action(),
                "label": format!("{:?}", e),
            })
        })
        .collect();
    Json(events)
}

// ==================== 通知历史 ====================

#[derive(Deserialize)]
pub struct ListHistoryQuery {
    pub status: Option<String>,
    pub event_type: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

pub async fn list_history(
    State(state): State<std::sync::Arc<AppState>>,
    axum::extract::Query(query): axum::extract::Query<ListHistoryQuery>,
) -> impl IntoResponse {
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;

    match notifications_dao::list_history(
        &state.db,
        query.status.as_deref(),
        query.event_type.as_deref(),
        offset,
        page_size,
    )
    .await
    {
        Ok((entries, total)) => {
            let resp = serde_json::json!({
                "items": entries,
                "total": total,
                "page": page,
                "page_size": page_size,
            });
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

// ==================== 死信管理 ====================

pub async fn retry_dead(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match notifications_dao::retry_dead(&state.db, id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

pub async fn delete_dead(
    State(state): State<std::sync::Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match notifications_dao::delete_dead(&state.db, id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_string())).into_response(),
    }
}

/// 加密渠道 config 中的敏感字段（webhook secret、smtp password）
fn encrypt_sensitive_fields(
    config: &str,
    channel_type: &NotificationChannelType,
) -> Result<String, String> {
    let mut parsed: serde_json::Value =
        serde_json::from_str(config).map_err(|e| format!("config 不是合法的 JSON: {}", e))?;

    match channel_type {
        NotificationChannelType::Webhook => {
            if let Some(secret) = parsed.get("secret").and_then(|v| v.as_str()) {
                if !secret.is_empty() && !EncryptedCredential::is_encrypted(secret) {
                    let encrypted = EncryptedCredential::encrypt(secret)
                        .map_err(|e| format!("secret 加密失败: {}", e))?;
                    parsed["secret"] = serde_json::Value::String(encrypted.to_stored().to_string());
                }
            }
        }
        NotificationChannelType::Email => {
            if let Some(password) = parsed.get("smtp_password").and_then(|v| v.as_str()) {
                if !password.is_empty() && !EncryptedCredential::is_encrypted(password) {
                    let encrypted = EncryptedCredential::encrypt(password)
                        .map_err(|e| format!("smtp_password 加密失败: {}", e))?;
                    parsed["smtp_password"] =
                        serde_json::Value::String(encrypted.to_stored().to_string());
                }
            }
        }
    }

    serde_json::to_string(&parsed).map_err(|e| format!("JSON 序列化失败: {}", e))
}

/// 验证 webhook 渠道的 config JSON 中的 URL 不指向内网地址
fn validate_webhook_config(config: &str) -> Result<(), &'static str> {
    let parsed: serde_json::Value =
        serde_json::from_str(config).map_err(|_| "config 不是合法的 JSON")?;
    let url = parsed.get("url").and_then(|v| v.as_str()).unwrap_or("");
    if url.is_empty() {
        return Err("webhook config 缺少 url 字段");
    }
    let parsed_url = url::Url::parse(url).map_err(|_| "webhook url 格式无效")?;
    let scheme = parsed_url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("webhook url 必须以 http:// 或 https:// 开头");
    }
    let host = parsed_url.host_str().ok_or("webhook url 缺少主机名")?;
    // Url::host_str() 对 IPv6 返回 [::1] 含方括号，需去除后再检查
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if is_private_host(host) {
        return Err("webhook url 不允许指向内网地址");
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
    matches!(host, "localhost" | "localhost.localdomain")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn webhook_config(url: &str) -> String {
        serde_json::json!({"url": url, "secret": "test"}).to_string()
    }

    #[test]
    fn test_validate_webhook_config_at_sign_bypass() {
        // V1: @ 符号注入应被拦截
        let config = webhook_config("http://evil.com@127.0.0.1/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "@ 符号绕过应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_ipv6_bracket_bypass() {
        // V2: IPv6 方括号应被拦截
        let config = webhook_config("http://[::1]/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "IPv6 回环地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_ipv6_mapped_ipv4() {
        // V3: IPv6 映射 IPv4 内网地址应被拦截
        let config = webhook_config("http://[::ffff:10.0.0.1]/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "IPv6 映射 IPv4 内网地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_ipv6_ula() {
        // V4: IPv6 ULA 地址应被拦截
        let config = webhook_config("http://[fc00::1]/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "IPv6 ULA 地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_ipv6_link_local() {
        // V4: IPv6 链路本地地址应被拦截
        let config = webhook_config("http://[fe80::1]/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "IPv6 链路本地地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_cgn() {
        // V7: CGN 地址应被拦截
        let config = webhook_config("http://100.64.0.1/");
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "CGN 地址应被拦截");
    }

    #[test]
    fn test_validate_webhook_config_public_ip_allowed() {
        // 公网 IP 应通过
        let config = webhook_config("http://8.8.8.8/");
        let result = validate_webhook_config(&config);
        assert!(result.is_ok(), "公网 IP 应通过");
    }

    #[test]
    fn test_validate_webhook_config_domain_allowed() {
        // 域名应通过
        let config = webhook_config("http://example.com/");
        let result = validate_webhook_config(&config);
        assert!(result.is_ok(), "域名应通过");
    }

    #[test]
    fn test_validate_webhook_config_missing_url() {
        // 缺少 url 字段应报错
        let config = serde_json::json!({"secret": "test"}).to_string();
        let result = validate_webhook_config(&config);
        assert!(result.is_err(), "缺少 url 字段应报错");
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
}
