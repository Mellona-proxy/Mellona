use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use md5::{Digest, Md5};
use std::sync::Arc;

use crate::error::ApiError;
use crate::state::AppState;
use mellona_db::dao::settings_dao;

/// 默认头像缓存时间（秒）
const CACHE_TTL_SECS: u64 = 86400; // 24 小时

/// 获取用户头像
///
/// 从 Gravatar 获取头像，本地缓存 24 小时。
/// 无 acme_email 或获取失败时，Gravatar 会返回默认头像（d=mp）。
#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/avatar",
    responses(
        (status = 200, description = "头像图片", content_type = "image/png"),
    )
))]
pub async fn get_avatar(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let email = settings_dao::get(&state.db, "acme_email")
        .await
        .ok()
        .filter(|e| !e.is_empty());

    let email = match email {
        Some(e) => e.to_lowercase(),
        None => return Ok(gravatar_redirect("0")),
    };

    let email_hash = compute_md5_hex(email.trim());

    // 检查缓存
    let cache_key = format!("avatar:{}", email_hash);
    if let Some(cached) = state.shared.get_setting(&cache_key) {
        if let Some((ts_str, data_b64)) = cached.split_once(';') {
            if let Ok(ts) = ts_str.parse::<i64>() {
                let now = chrono::Utc::now().timestamp();
                if now - ts < CACHE_TTL_SECS as i64 {
                    if let Ok(data) = base64::engine::general_purpose::STANDARD.decode(data_b64) {
                        return Ok(image_response(data));
                    }
                }
            }
        }
    }

    // 从 Gravatar 获取（d=mp: 无头像时返回简约默认头像）
    let url = format!("https://www.gravatar.com/avatar/{}?d=mp&s=128", email_hash);

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|e| mellona_core::CoreError::Internal(e.to_string()))?;

    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes) => {
                let data = bytes.to_vec();
                let now = chrono::Utc::now().timestamp();
                let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                let val = format!("{};{}", now, b64);
                let _ = settings_dao::set(&state.db, &cache_key, &val).await;
                let _ = state.shared.set_setting(&cache_key, &val);
                Ok(image_response(data))
            }
            Err(_) => Ok(gravatar_redirect(&email_hash)),
        },
        _ => Ok(gravatar_redirect(&email_hash)),
    }
}

/// 强制刷新头像缓存
pub async fn refresh_avatar(State(state): State<Arc<AppState>>) -> Result<StatusCode, ApiError> {
    let email = settings_dao::get(&state.db, "acme_email")
        .await
        .ok()
        .filter(|e| !e.is_empty());

    if let Some(email) = email {
        let email_hash = compute_md5_hex(email.trim().to_lowercase().trim());
        let cache_key = format!("avatar:{}", email_hash);
        state.shared.remove_setting(&cache_key);
    }

    Ok(StatusCode::OK)
}

fn compute_md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    format!("{:x}", result)
}

fn image_response(data: Vec<u8>) -> Response {
    let cache_header = format!("public, max-age={}", CACHE_TTL_SECS);
    (
        [
            ("content-type", "image/png"),
            ("cache-control", &cache_header),
        ],
        data,
    )
        .into_response()
}

/// 缓存未命中时，302 重定向到 Gravatar（让浏览器直接缓存）
fn gravatar_redirect(email_hash: &str) -> Response {
    let url = format!("https://www.gravatar.com/avatar/{}?d=mp&s=128", email_hash);
    (axum::http::StatusCode::FOUND, [("location", url)]).into_response()
}
