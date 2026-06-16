use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_core::types::{ListParams, PagedResponse, StreamEntry, validate_target_addr};
use mellona_db::dao::streams_dao;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/streams",
    params(ListParams),
    responses(
        (status = 200, description = "获取转发规则列表")
    )
))]
pub async fn list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Json<PagedResponse<StreamEntry>> {
    let streams: Vec<StreamEntry> = state
        .shared
        .streams
        .iter()
        .map(|s| s.value().clone())
        .collect();

    let keyword = params.keyword().map(String::from);
    if let Some(ref kw) = keyword {
        let kw_lower = kw.to_lowercase();
        Json(PagedResponse::new_filtered(streams, &params, |s| {
            s.name.to_lowercase().contains(&kw_lower)
                || s.target_addr.to_lowercase().contains(&kw_lower)
        }))
    } else {
        Json(PagedResponse::new(streams, &params))
    }
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/streams",
    request_body = StreamEntry,
    responses(
        (status = 200, description = "创建转发规则成功"),
        (status = 400, description = "参数错误"),
        (status = 409, description = "端口已被占用")
    )
))]
pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(entry): Json<StreamEntry>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if entry.protocol != "tcp" && entry.protocol != "udp" {
        return Err(
            CoreError::BadRequest(format!("协议必须是 tcp 或 udp: {}", entry.protocol)).into(),
        );
    }
    if entry.name.trim().is_empty() {
        return Err(CoreError::BadRequest("转发规则名称不能为空".to_string()).into());
    }
    if entry.listen_port == 0 {
        return Err(CoreError::BadRequest("监听端口不能为0".to_string()).into());
    }
    if entry.target_port == 0 {
        return Err(CoreError::BadRequest("目标端口不能为0".to_string()).into());
    }
    if entry.tls_enabled {
        if entry.tls_mode != "termination" && entry.tls_mode != "passthrough" {
            return Err(CoreError::BadRequest(format!(
                "TLS 模式必须是 termination 或 passthrough: {}",
                entry.tls_mode
            ))
            .into());
        }
        if entry.tls_mode == "termination" {
            if entry.cert_path.as_deref().unwrap_or("").is_empty()
                || entry.key_path.as_deref().unwrap_or("").is_empty()
            {
                return Err(CoreError::BadRequest(
                    "TLS 终止模式必须提供证书路径和私钥路径".to_string(),
                )
                .into());
            }
            mellona_core::path_util::validate_cert_path(entry.cert_path.as_deref().unwrap())
                .map_err(CoreError::BadRequest)?;
            mellona_core::path_util::validate_cert_path(entry.key_path.as_deref().unwrap())
                .map_err(CoreError::BadRequest)?;
        }
    }
    validate_target_addr(&entry.target_addr)
        .map_err(|e| ApiError::from(CoreError::BadRequest(e)))?;

    streams_dao::insert(&state.db, &entry).await?;
    state
        .shared
        .streams
        .insert(entry.name.clone(), entry.clone());
    if entry.enabled {
        state.stream_manager.spawn_stream_task(entry.clone());
    }

    state
        .audit(
            "stream_create",
            &entry.name,
            &format!(
                "{}:{}->{}:{}",
                entry.listen_port,
                entry.protocol.to_uppercase(),
                entry.target_addr,
                entry.target_port
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    put,
    path = "/api/streams/{name}",
    request_body = StreamEntry,
    params(
        ("name" = String, Path, description = "转发规则名称")
    ),
    responses(
        (status = 200, description = "更新转发规则成功"),
        (status = 404, description = "转发规则不存在")
    )
))]
pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    RealIp(ip): RealIp,
    Json(mut entry): Json<StreamEntry>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if entry.protocol != "tcp" && entry.protocol != "udp" {
        return Err(
            CoreError::BadRequest(format!("协议必须是 tcp 或 udp: {}", entry.protocol)).into(),
        );
    }
    if entry.target_port == 0 {
        return Err(CoreError::BadRequest("目标端口不能为0".to_string()).into());
    }
    if entry.tls_enabled {
        if entry.tls_mode != "termination" && entry.tls_mode != "passthrough" {
            return Err(CoreError::BadRequest(format!(
                "TLS 模式必须是 termination 或 passthrough: {}",
                entry.tls_mode
            ))
            .into());
        }
        if entry.tls_mode == "termination" {
            if entry.cert_path.as_deref().unwrap_or("").is_empty()
                || entry.key_path.as_deref().unwrap_or("").is_empty()
            {
                return Err(CoreError::BadRequest(
                    "TLS 终止模式必须提供证书路径和私钥路径".to_string(),
                )
                .into());
            }
            mellona_core::path_util::validate_cert_path(entry.cert_path.as_deref().unwrap())
                .map_err(CoreError::BadRequest)?;
            mellona_core::path_util::validate_cert_path(entry.key_path.as_deref().unwrap())
                .map_err(CoreError::BadRequest)?;
        }
    }
    validate_target_addr(&entry.target_addr)
        .map_err(|e| ApiError::from(CoreError::BadRequest(e)))?;

    entry.name = name.clone();

    let old = state.shared.streams.get(&name).map(|r| r.value().clone());
    let detail = format!(
        "{}:{}->{}:{}",
        entry.listen_port,
        entry.protocol.to_uppercase(),
        entry.target_addr,
        entry.target_port
    );
    let action = match old {
        Some(ref old_entry)
            if old_entry.enabled != entry.enabled
                && old_entry.listen_port == entry.listen_port
                && old_entry.target_addr == entry.target_addr
                && old_entry.target_port == entry.target_port =>
        {
            if entry.enabled {
                "stream_resume"
            } else {
                "stream_pause"
            }
        }
        _ => "stream_update",
    };

    streams_dao::update(&state.db, &name, &entry).await?;
    state.shared.streams.insert(name.clone(), entry.clone());
    state.stream_manager.restart_stream(entry).await;

    state.audit(action, &name, &detail, &ip.to_string()).await;

    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    delete,
    path = "/api/streams/{name}",
    params(
        ("name" = String, Path, description = "转发规则名称")
    ),
    responses(
        (status = 200, description = "删除转发规则成功"),
        (status = 404, description = "转发规则不存在")
    )
))]
pub async fn delete(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    streams_dao::delete(&state.db, &name).await?;
    let port_info = state
        .shared
        .streams
        .get(&name)
        .map(|r| {
            format!(
                "{}:{}->{}:{}",
                r.listen_port,
                r.protocol.to_uppercase(),
                r.target_addr,
                r.target_port
            )
        })
        .unwrap_or_default();
    state.shared.streams.remove(&name);
    state.stream_manager.stop_stream(&name).await;

    state
        .audit("stream_delete", &name, &port_info, &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}
