use axum::Json;
use axum::extract::{Query, State};
use mellona_core::types::{AuditLogEntry, PagedResponse};
use mellona_db::dao::audit_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::state::AppState;

fn category_to_actions(category: &str) -> Option<Vec<String>> {
    let actions: Vec<&str> = match category {
        "auth" => vec!["login_success", "login_failure", "password_change"],
        "route" => vec![
            "route_create",
            "route_update",
            "route_delete",
            "stream_create",
            "stream_update",
            "stream_pause",
            "stream_resume",
            "stream_delete",
            "circuit_breaker",
        ],
        "cert" => vec![
            "cert_upload",
            "cert_upload_file",
            "cert_delete",
            "cert_update",
            "cert_issue",
            "cert_renew",
            "cert_expiring",
        ],
        "dns" => vec![
            "dns_provider_create",
            "dns_provider_update",
            "dns_provider_delete",
            "ddns_task_create",
            "ddns_task_update",
            "ddns_task_delete",
            "ddns_update",
            "ddns_ip_change",
        ],
        "access_control" => vec![
            "access_rule_create",
            "access_rule_update",
            "access_rule_delete",
            "basic_auth_create",
            "basic_auth_update",
            "basic_auth_delete",
            "rate_limit_create",
            "rate_limit_update",
            "rate_limit_delete",
            "rule_group_create",
            "rule_group_update",
            "rule_group_delete",
            "rule_group_bind",
            "route_acl_bind",
            "route_acl_unbind",
            "route_acl_set",
            "geoip_db_upload",
            "geoip_db_download",
            "geoip_rule_update",
            "geoip_rule_import",
            "geoip_rule_delete",
            "geoip_maxmind_key_save",
        ],
        "system" => vec![
            "settings_update",
            "system_reload",
            "config_import",
            "config_export",
        ],
        _ => return None,
    };
    Some(actions.iter().map(|s| s.to_string()).collect())
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::IntoParams))]
pub struct AuditListParams {
    pub page: Option<u64>,
    pub page_size: Option<u64>,
    pub action: Option<String>,
    pub category: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AuditCleanupRequest {
    #[cfg_attr(feature = "swagger", schema(example = 90))]
    pub keep_days: u64,
    /// 可选：只清理指定 category 的日志
    pub category: Option<String>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/audit",
    params(AuditListParams),
    responses(
        (status = 200, description = "获取审计日志列表")
    )
))]
pub async fn list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AuditListParams>,
) -> Result<Json<PagedResponse<AuditLogEntry>>, ApiError> {
    let page = params.page.unwrap_or(1).max(1);
    let page_size = params.page_size.unwrap_or(20).clamp(1, 100);
    let action_filter = params.action.as_deref().filter(|a| !a.is_empty());
    let actions_filter = params
        .category
        .as_deref()
        .filter(|c| !c.is_empty())
        .and_then(category_to_actions);

    let (items, total) = audit_dao::list(
        &state.db,
        page,
        page_size,
        action_filter,
        actions_filter.as_deref(),
    )
    .await?;

    Ok(Json(PagedResponse {
        total,
        page,
        page_size,
        items,
    }))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/audit/cleanup",
    request_body = AuditCleanupRequest,
    responses(
        (status = 200, description = "清理审计日志成功")
    )
))]
pub async fn cleanup(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AuditCleanupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let keep_days = req.keep_days.max(1);
    let actions_filter = req
        .category
        .as_deref()
        .filter(|c| !c.is_empty())
        .and_then(category_to_actions);
    let deleted = audit_dao::cleanup(&state.db, keep_days, actions_filter.as_deref()).await?;
    Ok(Json(json!({ "ok": true, "deleted": deleted })))
}
