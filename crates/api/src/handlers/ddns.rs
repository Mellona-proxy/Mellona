use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_db::dao::{ddns_tasks_dao, dns_providers_dao};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct CreateDdnsTaskRequest {
    pub name: String,
    pub dns_provider_id: i64,
    pub domains: String,
    pub record_type: Option<String>,
    pub ip_source: Option<String>,
    pub ip_detect_url: Option<String>,
    pub manual_ip: Option<String>,
    pub ttl: Option<u32>,
    pub check_interval: Option<u32>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateDdnsTaskRequest {
    pub name: Option<String>,
    pub dns_provider_id: Option<i64>,
    pub domains: Option<String>,
    pub record_type: Option<String>,
    pub ip_source: Option<String>,
    pub ip_detect_url: Option<String>,
    pub manual_ip: Option<String>,
    pub ttl: Option<u32>,
    pub check_interval: Option<u32>,
    pub enabled: Option<bool>,
}

pub async fn list(State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, ApiError> {
    let tasks = ddns_tasks_dao::list(&state.db).await?;
    let items: Vec<serde_json::Value> = tasks
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "dns_provider_id": t.dns_provider_id,
                "domains": t.domains,
                "record_type": t.record_type,
                "ip_source": t.ip_source,
                "ip_detect_url": t.ip_detect_url,
                "manual_ip": t.manual_ip,
                "ttl": t.ttl,
                "check_interval": t.check_interval,
                "last_ip": t.last_ip,
                "last_check_at": t.last_check_at,
                "last_update_at": t.last_update_at,
                "last_result": t.last_result,
                "enabled": t.enabled,
                "created_at": t.created_at,
                "updated_at": t.updated_at,
            })
        })
        .collect();

    Ok(Json(json!({"items": items})))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let task = ddns_tasks_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| CoreError::NotFound("DDNS 任务不存在".to_string()))?;

    Ok(Json(json!({
        "id": task.id,
        "name": task.name,
        "dns_provider_id": task.dns_provider_id,
        "domains": task.domains,
        "record_type": task.record_type,
        "ip_source": task.ip_source,
        "ip_detect_url": task.ip_detect_url,
        "manual_ip": task.manual_ip,
        "ttl": task.ttl,
        "check_interval": task.check_interval,
        "last_ip": task.last_ip,
        "last_check_at": task.last_check_at,
        "last_update_at": task.last_update_at,
        "last_result": task.last_result,
        "enabled": task.enabled,
        "created_at": task.created_at,
        "updated_at": task.updated_at,
    })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<CreateDdnsTaskRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if req.name.trim().is_empty() {
        return Err(CoreError::BadRequest("DDNS 任务名称不能为空".to_string()).into());
    }

    let record_type = req.record_type.as_deref().unwrap_or("A");
    if !["A", "AAAA"].contains(&record_type) {
        return Err(CoreError::BadRequest(format!(
            "不支持的记录类型: {}，仅支持 A/AAAA",
            record_type
        ))
        .into());
    }

    let ip_source = req.ip_source.as_deref().unwrap_or("auto");
    if !["auto", "manual", "interface"].contains(&ip_source) {
        return Err(CoreError::BadRequest(format!(
            "不支持的 IP 来源: {}，仅支持 auto/manual/interface",
            ip_source
        ))
        .into());
    }

    let _ = dns_providers_dao::get_by_id(&state.db, req.dns_provider_id)
        .await?
        .ok_or_else(|| CoreError::NotFound("DNS Provider 不存在".to_string()))?;

    let domain_entries: Vec<mellona_ddns::DdnsDomainEntry> = serde_json::from_str(&req.domains)
        .map_err(|_| {
            CoreError::BadRequest(
                "domains 格式错误，应为 [{\"host\":\"www\",\"domain\":\"example.com\"}]"
                    .to_string(),
            )
        })?;

    for entry in &domain_entries {
        if entry.domain.is_empty() {
            return Err(CoreError::BadRequest("domain 不能为空".to_string()).into());
        }
        if !entry.domain.contains('.') {
            return Err(CoreError::BadRequest(format!(
                "domain '{}' 格式无效，应为完整域名",
                entry.domain
            ))
            .into());
        }
    }

    if ip_source == "auto" {
        if let Some(ref url) = req.ip_detect_url {
            if !url.is_empty() {
                mellona_ddns::validate_ip_detect_url(url)
                    .await
                    .map_err(CoreError::BadRequest)?;
            }
        } else {
            return Err(
                CoreError::BadRequest("auto 模式必须提供 ip_detect_url".to_string()).into(),
            );
        }
    }

    if ip_source == "manual" {
        if let Some(ref ip) = req.manual_ip {
            if !ip.is_empty() {
                mellona_ddns::validate_ip(ip, record_type).map_err(CoreError::BadRequest)?;
            }
        } else {
            return Err(CoreError::BadRequest("manual 模式必须提供 manual_ip".to_string()).into());
        }
    }

    if let Some(ttl) = req.ttl
        && ttl > 86400
    {
        return Err(CoreError::BadRequest("TTL 不能超过 86400 秒".to_string()).into());
    }

    if let Some(interval) = req.check_interval {
        if interval < 10 {
            return Err(CoreError::BadRequest("检查间隔不能小于 10 秒".to_string()).into());
        }
        if interval > 86400 {
            return Err(CoreError::BadRequest("检查间隔不能超过 86400 秒".to_string()).into());
        }
    }

    let create_req = ddns_tasks_dao::DdnsTaskCreate {
        name: req.name.clone(),
        dns_provider_id: req.dns_provider_id,
        domains: req.domains.clone(),
        record_type: Some(record_type.to_string()),
        ip_source: Some(ip_source.to_string()),
        ip_detect_url: req.ip_detect_url,
        manual_ip: req.manual_ip,
        ttl: req.ttl,
        check_interval: req.check_interval,
        enabled: req.enabled,
    };

    let id = ddns_tasks_dao::create(&state.db, &create_req).await?;

    state
        .audit(
            "ddns_task_create",
            &req.name,
            &format!(
                "id={}, record_type={}, dns_provider_id={}",
                id, record_type, req.dns_provider_id
            ),
            &ip.to_string(),
        )
        .await;

    tracing::info!(id = id, name = %req.name, "DDNS 任务已创建");

    // 创建后立即触发一次检查
    if req.enabled.unwrap_or(true) {
        let trigger_pool = state.db.clone();
        let trigger_event_bus = state.shared.event_bus.clone();
        tokio::spawn(async move {
            if let Err(e) =
                mellona_ddns::run_task_manually(&trigger_pool, &trigger_event_bus, id).await
            {
                tracing::warn!(task_id = id, error = %e, "DDNS 创建后首次检查失败");
            }
        });
    }

    Ok(Json(json!({
        "id": id,
        "message": "DDNS 任务创建成功"
    })))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    RealIp(ip): RealIp,
    Json(req): Json<UpdateDdnsTaskRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(ref name) = req.name
        && name.trim().is_empty()
    {
        return Err(CoreError::BadRequest("任务名称不能为空".to_string()).into());
    }

    if let Some(ref record_type) = req.record_type
        && !["A", "AAAA"].contains(&record_type.as_str())
    {
        return Err(CoreError::BadRequest(format!(
            "不支持的记录类型: {}，仅支持 A/AAAA",
            record_type
        ))
        .into());
    }

    if let Some(ref ip_source) = req.ip_source
        && !["auto", "manual", "interface"].contains(&ip_source.as_str())
    {
        return Err(CoreError::BadRequest(format!(
            "不支持的 IP 来源: {}，仅支持 auto/manual/interface",
            ip_source
        ))
        .into());
    }

    if let Some(dns_provider_id) = req.dns_provider_id {
        let _ = dns_providers_dao::get_by_id(&state.db, dns_provider_id)
            .await?
            .ok_or_else(|| CoreError::NotFound("DNS Provider 不存在".to_string()))?;
    }

    if let Some(ref domains) = req.domains {
        let domain_entries: Vec<mellona_ddns::DdnsDomainEntry> = serde_json::from_str(domains)
            .map_err(|_| {
                CoreError::BadRequest(
                    "domains 格式错误，应为 [{\"host\":\"www\",\"domain\":\"example.com\"}]"
                        .to_string(),
                )
            })?;

        for entry in &domain_entries {
            if entry.domain.is_empty() {
                return Err(CoreError::BadRequest("domain 不能为空".to_string()).into());
            }
            if !entry.domain.contains('.') {
                return Err(CoreError::BadRequest(format!(
                    "domain '{}' 格式无效，应为完整域名",
                    entry.domain
                ))
                .into());
            }
        }
    }

    if let Some(ref ip_detect_url) = req.ip_detect_url
        && !ip_detect_url.is_empty()
    {
        let effective_source = req.ip_source.as_deref().unwrap_or("");
        if effective_source == "auto" {
            mellona_ddns::validate_ip_detect_url(ip_detect_url)
                .await
                .map_err(CoreError::BadRequest)?;
        }
    }

    if let Some(ref manual_ip) = req.manual_ip
        && !manual_ip.is_empty()
    {
        let effective_source = req.ip_source.as_deref().unwrap_or("");
        if effective_source == "manual" {
            let effective_record_type = req.record_type.as_deref().unwrap_or("A");
            mellona_ddns::validate_ip(manual_ip, effective_record_type)
                .map_err(CoreError::BadRequest)?;
        }
    }

    if let Some(ttl) = req.ttl
        && ttl > 86400
    {
        return Err(CoreError::BadRequest("TTL 不能超过 86400 秒".to_string()).into());
    }

    if let Some(interval) = req.check_interval {
        if interval < 10 {
            return Err(CoreError::BadRequest("检查间隔不能小于 10 秒".to_string()).into());
        }
        if interval > 86400 {
            return Err(CoreError::BadRequest("检查间隔不能超过 86400 秒".to_string()).into());
        }
    }

    let update_req = ddns_tasks_dao::DdnsTaskUpdate {
        name: req.name,
        dns_provider_id: req.dns_provider_id,
        domains: req.domains,
        record_type: req.record_type,
        ip_source: req.ip_source,
        ip_detect_url: req.ip_detect_url,
        manual_ip: req.manual_ip,
        ttl: req.ttl,
        check_interval: req.check_interval,
        enabled: req.enabled,
    };

    ddns_tasks_dao::update(&state.db, id, &update_req).await?;

    state
        .audit(
            "ddns_task_update",
            &format!("id={}", id),
            &format!(
                "dns_provider_id={}",
                req.dns_provider_id
                    .map_or("unchanged".to_string(), |v| v.to_string())
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"message": "DDNS 任务更新成功"})))
}

pub async fn delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    ddns_tasks_dao::delete(&state.db, id).await?;

    state
        .audit(
            "ddns_task_delete",
            &format!("id={}", id),
            "",
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"message": "DDNS 任务删除成功"})))
}

pub async fn trigger(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    mellona_ddns::run_task_manually(&state.db, &state.shared.event_bus, id)
        .await
        .map_err(CoreError::Internal)?;

    state
        .audit(
            "ddns_task_trigger",
            &format!("id={}", id),
            "",
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"message": "DDNS 任务已手动触发"})))
}

#[derive(Deserialize)]
pub struct DetectIpQuery {
    pub ip_source: String,
    pub record_type: Option<String>,
    pub interface: Option<String>,
    pub ip_detect_url: Option<String>,
}

pub async fn detect_ip(
    Query(query): Query<DetectIpQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record_type = query.record_type.as_deref().unwrap_or("A");
    if !["A", "AAAA"].contains(&record_type) {
        return Err(CoreError::BadRequest(format!(
            "不支持的记录类型: {}，仅支持 A/AAAA",
            record_type
        ))
        .into());
    }

    match query.ip_source.as_str() {
        "interface" => {
            let interface_name = query.interface.as_deref().unwrap_or("");
            let ips = mellona_ddns::detect_interface_ips(record_type, interface_name)
                .map_err(CoreError::Internal)?;

            let items: Vec<serde_json::Value> = ips
                .iter()
                .map(|ip| {
                    json!({
                        "ip": ip.ip,
                        "interface": ip.interface,
                        "is_public": ip.is_public,
                    })
                })
                .collect();

            Ok(Json(json!({
                "ip_source": "interface",
                "record_type": record_type,
                "ips": items,
            })))
        }
        "auto" => {
            let url = query.ip_detect_url.as_deref().unwrap_or("");
            if url.is_empty() {
                return Err(CoreError::BadRequest(
                    "auto 模式需要提供 ip_detect_url 参数".to_string(),
                )
                .into());
            }

            mellona_ddns::validate_ip_detect_url(url)
                .await
                .map_err(CoreError::BadRequest)?;

            let detected = mellona_ddns::detect_auto_ip(url, record_type)
                .await
                .map_err(CoreError::Internal)?;

            Ok(Json(json!({
                "ip_source": "auto",
                "record_type": record_type,
                "ips": [{
                    "ip": detected.ip,
                    "interface": detected.interface,
                    "is_public": detected.is_public,
                }],
            })))
        }
        "manual" => Ok(Json(json!({
            "ip_source": "manual",
            "record_type": record_type,
            "ips": [],
        }))),
        _ => Err(CoreError::BadRequest(format!(
            "不支持的 IP 来源: {}，仅支持 auto/manual/interface",
            query.ip_source
        ))
        .into()),
    }
}
