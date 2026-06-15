use axum::Json;
use axum::extract::State;
use bcrypt::{DEFAULT_COST, hash, verify};
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use mellona_core::CoreError;
use mellona_core::rand_util::rand_byte;
use mellona_core::types::Claims;
use mellona_db::dao::settings_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct LoginRequest {
    #[cfg_attr(feature = "swagger", schema(example = "my_password"))]
    pub password: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ChangePasswordRequest {
    #[cfg_attr(feature = "swagger", schema(example = "old_password"))]
    pub old_password: String,
    #[cfg_attr(feature = "swagger", schema(example = "new_password123"))]
    pub password: String,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "登录成功"),
        (status = 401, description = "密码错误"),
        (status = 429, description = "登录尝试过于频繁")
    )
))]
pub async fn login(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<LoginRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 概率性清理过期的登录尝试记录（约每 50 次请求清理一次）
    if rand_byte() < 5 {
        let cutoff = Instant::now() - std::time::Duration::from_secs(600);
        state
            .shared
            .login_attempts
            .retain(|_, (count, first)| *count > 0 && *first > cutoff);
    }

    {
        let mut entry = state
            .shared
            .login_attempts
            .entry(ip)
            .or_insert((0u32, Instant::now()));
        let (count, first) = *entry.value();
        if count >= 5 && first.elapsed().as_secs() < 300 {
            return Err(
                CoreError::RateLimited("登录尝试过于频繁，请5分钟后再试".to_string()).into(),
            );
        }
        if first.elapsed().as_secs() >= 300 {
            entry.0 = 0;
            entry.1 = Instant::now();
        }
    }

    let stored_hash = settings_dao::get(&state.db, "password_hash")
        .await
        .unwrap_or_default();

    let ok = if stored_hash.is_empty() {
        false
    } else {
        verify(&req.password, &stored_hash).unwrap_or(false)
    };

    if ok {
        state.shared.login_attempts.remove(&ip);

        state
            .audit("login_success", "admin", "", &ip.to_string())
            .await;

        let secret = settings_dao::get_jwt_secret(&state.db).await?;
        let ver = state.shared.token_version.load(Ordering::Relaxed);
        let claims = Claims {
            sub: "admin".to_string(),
            exp: (Utc::now() + Duration::hours(24)).timestamp() as usize,
            ver,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .map_err(|e| CoreError::Internal(e.to_string()))?;

        Ok(Json(json!({ "token": token })))
    } else {
        let mut entry = state
            .shared
            .login_attempts
            .entry(ip)
            .or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.1 = Instant::now();

        state
            .audit(
                "login_failure",
                "admin",
                &format!("attempt_{} from {}", entry.0, ip),
                &ip.to_string(),
            )
            .await;

        Err(CoreError::Unauthorized("密码错误".to_string()).into())
    }
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/auth/change-password",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "密码修改成功"),
        (status = 400, description = "参数错误"),
        (status = 401, description = "旧密码错误")
    )
))]
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if req.password.len() < 8 {
        return Err(CoreError::BadRequest("密码至少8位".to_string()).into());
    }

    let stored_hash = settings_dao::get(&state.db, "password_hash")
        .await
        .unwrap_or_default();

    if stored_hash.is_empty() || !verify(&req.old_password, &stored_hash).unwrap_or(false) {
        return Err(CoreError::Unauthorized("旧密码错误".to_string()).into());
    }

    let hashed = hash(&req.password, DEFAULT_COST)
        .map_err(|e| CoreError::Internal(format!("密码哈希失败: {}", e)))?;

    settings_dao::set(&state.db, "password_hash", &hashed).await?;

    let new_ver = state.shared.token_version.fetch_add(1, Ordering::Relaxed) + 1;
    settings_dao::set(&state.db, "token_version", &new_ver.to_string()).await?;

    state
        .audit("password_change", "admin", "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

pub fn verify_token(token: &str, secret: &str, current_ver: u64) -> bool {
    match decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    ) {
        Ok(data) => data.claims.ver == current_ver,
        Err(_) => false,
    }
}
