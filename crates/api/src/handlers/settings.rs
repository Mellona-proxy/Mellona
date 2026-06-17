use axum::Json;
use axum::extract::State;
use mellona_core::path_util;
use mellona_db::dao::settings_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateSettingsRequest {
    #[cfg_attr(feature = "swagger", schema(example = "admin@example.com"))]
    pub acme_email: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "letsencrypt"))]
    pub acme_ca: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "444"))]
    pub default_site_type: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = ""))]
    pub default_site_value: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "1.1.1.0/24,2.2.2.0/24"))]
    pub trusted_proxies: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "30"))]
    pub cert_renew_before_days: Option<u32>,
    /// 管理 API 端口（修改后需重启生效）
    pub api_port: Option<u16>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/settings",
    responses(
        (status = 200, description = "获取系统设置")
    )
))]
pub async fn get_settings(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let acme_email = state.shared.get_setting("acme_email").unwrap_or_default();
    let acme_ca = state.shared.get_setting("acme_ca").unwrap_or_default();
    let default_site_type = state
        .shared
        .get_setting("default_site_type")
        .unwrap_or_else(|| "444".to_string());
    let default_site_value = state
        .shared
        .get_setting("default_site_value")
        .unwrap_or_default();
    let trusted_proxies = state
        .shared
        .get_setting("trusted_proxies")
        .unwrap_or_default();
    let cert_renew_before_days: u32 = state
        .shared
        .get_setting("cert_renew_before_days")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    // 从数据库读取 api_port，若无则从当前监听地址解析
    let api_port: u16 = state
        .shared
        .get_setting("api_port")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            state
                .shared
                .config
                .api_listen_addr
                .rsplit(':')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(9000)
        });

    Ok(Json(json!({
        "acme_email": acme_email,
        "acme_ca": acme_ca,
        "default_site_type": default_site_type,
        "default_site_value": default_site_value,
        "trusted_proxies": trusted_proxies,
        "cert_renew_before_days": cert_renew_before_days,
        "api_port": api_port
    })))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    put,
    path = "/api/settings",
    request_body = UpdateSettingsRequest,
    responses(
        (status = 200, description = "更新系统设置成功")
    )
))]
pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(email) = req.acme_email {
        if !email.is_empty() && !email.contains('@') {
            return Err(
                mellona_core::CoreError::BadRequest("ACME 邮箱格式无效".to_string()).into(),
            );
        }
        settings_dao::set(&state.db, "acme_email", &email).await?;
        state.shared.set_setting("acme_email", &email);
    }
    if let Some(ca) = req.acme_ca {
        let valid_ca = ["letsencrypt", "buypass", "zerossl"];
        if !ca.is_empty() && !valid_ca.contains(&ca.as_str()) {
            return Err(mellona_core::CoreError::BadRequest(format!(
                "acme_ca 必须是以下之一: {}",
                valid_ca.join(", ")
            ))
            .into());
        }
        settings_dao::set(&state.db, "acme_ca", &ca).await?;
        state.shared.set_setting("acme_ca", &ca);
    }
    if let Some(site_type) = req.default_site_type {
        let valid: &[&str] = &["444", "welcome", "error", "redirect", "custom", "file"];
        if !valid.contains(&site_type.as_str()) {
            return Err(mellona_core::CoreError::BadRequest(format!(
                "default_site_type 必须是以下之一: {}",
                valid.join(", ")
            ))
            .into());
        }
        let old_type = state
            .shared
            .get_setting("default_site_type")
            .unwrap_or_else(|| "444".to_string());
        settings_dao::set(&state.db, "default_site_type", &site_type).await?;
        state.shared.set_setting("default_site_type", &site_type);
        if site_type != old_type {
            settings_dao::set(&state.db, "default_site_value", "").await?;
            state.shared.set_setting("default_site_value", "");
        }
    }
    if let Some(site_value) = req.default_site_value {
        if site_value.len() > 65535 {
            return Err(mellona_core::CoreError::BadRequest(
                "default_site_value 内容过长，最大 65535 字节".to_string(),
            )
            .into());
        }
        let site_type = state
            .shared
            .get_setting("default_site_type")
            .unwrap_or_else(|| "444".to_string());
        if site_type == "file" {
            path_util::validate_file_path(&site_value)
                .map_err(mellona_core::CoreError::BadRequest)?;
        }
        if site_type == "redirect"
            && !site_value.starts_with("http://")
            && !site_value.starts_with("https://")
        {
            return Err(mellona_core::CoreError::BadRequest(
                "重定向目标必须以 http:// 或 https:// 开头".to_string(),
            )
            .into());
        }
        settings_dao::set(&state.db, "default_site_value", &site_value).await?;
        state.shared.set_setting("default_site_value", &site_value);
    }
    if let Some(trusted_proxies) = req.trusted_proxies {
        if !trusted_proxies.is_empty() {
            mellona_core::TrustedProxies::from_config(&trusted_proxies);
        }
        settings_dao::set(&state.db, "trusted_proxies", &trusted_proxies).await?;
        state
            .shared
            .set_setting("trusted_proxies", &trusted_proxies);
    }
    if let Some(days) = req.cert_renew_before_days {
        if days < 1 {
            return Err(
                mellona_core::CoreError::BadRequest("续签提前天数最小为1天".to_string()).into(),
            );
        }
        let val = days.to_string();
        settings_dao::set(&state.db, "cert_renew_before_days", &val).await?;
        state.shared.set_setting("cert_renew_before_days", &val);
    }
    if let Some(port) = req.api_port {
        if port == 0 {
            return Err(mellona_core::CoreError::BadRequest(
                "端口号必须在 1-65535 之间".to_string(),
            )
            .into());
        }
        // 检查端口是否可用（排除当前正在监听的端口）
        let current_port: u16 = state
            .shared
            .config
            .api_listen_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(9000);
        if port != current_port {
            let bind_addr = format!("0.0.0.0:{}", port);
            match tokio::net::TcpListener::bind(&bind_addr).await {
                Ok(_) => {} // 端口可用，立即关闭测试监听
                Err(_) => {
                    return Err(mellona_core::CoreError::BadRequest(format!(
                        "端口 {} 已被占用或不可用",
                        port
                    ))
                    .into());
                }
            }
        }
        let val = port.to_string();
        settings_dao::set(&state.db, "api_port", &val).await?;
        state.shared.set_setting("api_port", &val);
    }

    state
        .audit("settings_update", "system", "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}
