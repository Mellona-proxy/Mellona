use axum::Json;
use axum::extract::{Path, State};
use mellona_core::CoreError;
use mellona_db::dao::dns_providers_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateDnsProviderRequest {
    pub provider: String,
    pub name: String,
    pub credentials: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateDnsProviderRequest {
    pub name: Option<String>,
    pub credentials: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn list(State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, ApiError> {
    let providers = dns_providers_dao::list(&state.db).await?;
    let items: Vec<serde_json::Value> = providers
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "provider": p.provider,
                "name": p.name,
                "enabled": p.enabled,
                "created_at": p.created_at,
                "updated_at": p.updated_at,
            })
        })
        .collect();

    Ok(Json(json!({"items": items})))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = dns_providers_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| CoreError::NotFound("DNS Provider 不存在".to_string()))?;

    Ok(Json(json!({
        "id": provider.id,
        "provider": provider.provider,
        "name": provider.name,
        "enabled": provider.enabled,
        "created_at": provider.created_at,
        "updated_at": provider.updated_at,
    })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<CreateDnsProviderRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let valid_providers = [
        "cloudflare",
        "tencent_cloud",
        "tencent_cloud_intl",
        "aliyun",
        "aliyun_intl",
        "rfc2136",
    ];
    if !valid_providers.contains(&req.provider.as_str()) {
        return Err(CoreError::BadRequest(format!(
            "不支持的 DNS Provider: {}，支持: {}",
            req.provider,
            valid_providers.join(", ")
        ))
        .into());
    }

    if req.name.trim().is_empty() {
        return Err(CoreError::BadRequest("DNS Provider 名称不能为空".to_string()).into());
    }

    serde_json::from_str::<serde_json::Value>(&req.credentials)
        .map_err(|e| CoreError::BadRequest(format!("credentials 不是合法的 JSON: {}", e)))?;

    mellona_core::create_provider(&req.provider, &req.credentials)
        .map_err(|e| CoreError::BadRequest(format!("DNS Provider 凭证校验失败: {}", e)))?;

    let create_req = dns_providers_dao::DnsProviderCreate {
        provider: req.provider.clone(),
        name: req.name.clone(),
        credentials: req.credentials,
        enabled: req.enabled,
    };

    let id = dns_providers_dao::create(&state.db, &create_req).await?;

    state
        .audit(
            "dns_provider_create",
            &req.name,
            &format!(
                "provider={}, id={}, credentials_encrypted=true",
                req.provider, id
            ),
            &ip.to_string(),
        )
        .await;

    tracing::info!(provider = %req.provider, id = id, "DNS Provider 已创建");

    Ok(Json(json!({
        "id": id,
        "message": "DNS Provider 创建成功"
    })))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    RealIp(ip): RealIp,
    Json(req): Json<UpdateDnsProviderRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(ref name) = req.name
        && name.trim().is_empty()
    {
        return Err(CoreError::BadRequest("DNS Provider 名称不能为空".to_string()).into());
    }

    if let Some(ref credentials) = req.credentials {
        serde_json::from_str::<serde_json::Value>(credentials)
            .map_err(|e| CoreError::BadRequest(format!("credentials 不是合法的 JSON: {}", e)))?;

        let existing = dns_providers_dao::get_by_id(&state.db, id)
            .await?
            .ok_or_else(|| CoreError::NotFound("DNS Provider 不存在".to_string()))?;

        mellona_core::create_provider(&existing.provider, credentials)
            .map_err(|e| CoreError::BadRequest(format!("DNS Provider 凭证校验失败: {}", e)))?;
    }

    let credentials_changed = req.credentials.is_some();
    let update_req = dns_providers_dao::DnsProviderUpdate {
        name: req.name,
        credentials: req.credentials,
        enabled: req.enabled,
    };

    dns_providers_dao::update(&state.db, id, &update_req).await?;

    state
        .audit(
            "dns_provider_update",
            &format!("id={}", id),
            &format!("credentials_encrypted={}", credentials_changed),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"message": "DNS Provider 更新成功"})))
}

pub async fn delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    dns_providers_dao::delete(&state.db, id).await?;

    state
        .audit(
            "dns_provider_delete",
            &format!("id={}", id),
            "",
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"message": "DNS Provider 删除成功"})))
}

pub async fn list_provider_types() -> Json<serde_json::Value> {
    let types = json!([
        {
            "id": "cloudflare",
            "name": "Cloudflare",
            "credentials_format": {
                "api_token": "Cloudflare API Token (Zone:DNS:Edit 权限)"
            }
        },
        {
            "id": "tencent_cloud",
            "name": "腾讯云 DNSPod",
            "credentials_format": {
                "secret_id": "腾讯云 SecretId",
                "secret_key": "腾讯云 SecretKey"
            }
        },
        {
            "id": "tencent_cloud_intl",
            "name": "腾讯云 DNSPod (国际)",
            "credentials_format": {
                "secret_id": "腾讯云国际 SecretId",
                "secret_key": "腾讯云国际 SecretKey"
            }
        },
        {
            "id": "aliyun",
            "name": "阿里云 Alidns",
            "credentials_format": {
                "access_key_id": "阿里云 AccessKeyId",
                "access_key_secret": "阿里云 AccessKeySecret"
            }
        },
        {
            "id": "aliyun_intl",
            "name": "阿里云 Alidns (国际)",
            "credentials_format": {
                "access_key_id": "阿里云国际 AccessKeyId",
                "access_key_secret": "阿里云国际 AccessKeySecret"
            }
        },
        {
            "id": "rfc2136",
            "name": "RFC 2136 (TSIG)",
            "credentials_format": {
                "server": "DNS 服务器地址 (如 192.168.1.1:53)",
                "key_name": "TSIG 密钥名称",
                "key": "TSIG 密钥 (Base64 编码)",
                "algorithm": "TSIG 算法 (可选，默认 hmac-sha256，可选 hmac-md5/hmac-sha1/hmac-sha256/hmac-sha384/hmac-sha512)",
                "protocol": "传输协议 (可选，tcp 或 udp，默认 tcp)"
            }
        }
    ]);

    Json(json!({"items": types}))
}
