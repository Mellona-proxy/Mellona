use axum::Json;
use axum::extract::{Path, State};
use mellona_core::CoreError;
use mellona_core::rate_limit::RateLimitRule;
use mellona_db::dao::{
    location_acl_rules_dao, rate_limit_rules_dao, route_acl_rules_dao, rule_groups_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateRateLimitRequest {
    pub name: String,
    pub scope: String,
    pub requests_per_minute: u32,
    pub burst: u32,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateRateLimitRequest {
    pub name: Option<String>,
    pub scope: Option<String>,
    pub requests_per_minute: Option<u32>,
    pub burst: Option<u32>,
    pub enabled: Option<bool>,
}

fn validate_scope(scope: &str) -> Result<(), CoreError> {
    let valid = ["ip", "domain"];
    if !valid.contains(&scope) {
        return Err(CoreError::BadRequest(format!(
            "scope 必须是以下之一: {}",
            valid.join(", ")
        )));
    }
    Ok(())
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = rate_limit_rules_dao::list_all(&state.db).await?;
    let mut result = Vec::new();
    for r in &rules {
        let rid = r.id.unwrap_or(0);
        let direct = route_acl_rules_dao::count_by_rule(&state.db, "rate_limit", rid)
            .await
            .unwrap_or(0);
        let group = rule_groups_dao::count_group_items_by_rule(&state.db, "rate_limit", rid)
            .await
            .unwrap_or(0);
        result.push(json!({
            "id": r.id,
            "name": r.name,
            "scope": r.scope,
            "requests_per_minute": r.requests_per_minute,
            "burst": r.burst,
            "enabled": r.enabled,
            "binding_count": direct + group,
        }));
    }
    Ok(Json(json!({ "rules": result })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<CreateRateLimitRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_scope(&body.scope)?;

    if body.name.trim().is_empty() {
        return Err(CoreError::BadRequest("规则名称不能为空".to_string()).into());
    }

    if body.requests_per_minute == 0 {
        return Err(CoreError::BadRequest("requests_per_minute 必须大于0".to_string()).into());
    }
    if body.requests_per_minute > 100000 {
        return Err(
            CoreError::BadRequest("requests_per_minute 不能超过 100000".to_string()).into(),
        );
    }
    if body.burst == 0 {
        return Err(CoreError::BadRequest("burst 必须大于0".to_string()).into());
    }
    if body.burst > 100000 {
        return Err(CoreError::BadRequest("burst 不能超过 100000".to_string()).into());
    }

    let rule = RateLimitRule {
        id: None,
        name: body.name.clone(),
        scope: body.scope.clone(),
        requests_per_minute: body.requests_per_minute,
        burst: body.burst,
        enabled: body.enabled.unwrap_or(true),
    };

    let id = rate_limit_rules_dao::insert(&state.db, &rule).await?;

    state.rebuild_affected_rule_groups("rate_limit", id).await;
    state
        .rebuild_affected_domain_acl_rules("rate_limit", id)
        .await;

    state
        .audit(
            "rate_limit_create",
            &body.name,
            &format!(
                "scope={}, rpm={}, burst={}",
                body.scope, body.requests_per_minute, body.burst
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "id": id })))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
    Json(body): Json<UpdateRateLimitRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = rate_limit_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    if let Some(ref s) = body.scope {
        validate_scope(s)?;
    }
    if let Some(rpm) = body.requests_per_minute
        && rpm == 0
    {
        return Err(CoreError::BadRequest("requests_per_minute 必须大于0".to_string()).into());
    }
    if let Some(b) = body.burst
        && b == 0
    {
        return Err(CoreError::BadRequest("burst 必须大于0".to_string()).into());
    }

    let updated = RateLimitRule {
        id: Some(id),
        name: body.name.unwrap_or(existing.name),
        scope: body.scope.unwrap_or(existing.scope),
        requests_per_minute: body
            .requests_per_minute
            .unwrap_or(existing.requests_per_minute),
        burst: body.burst.unwrap_or(existing.burst),
        enabled: body.enabled.unwrap_or(existing.enabled),
    };

    rate_limit_rules_dao::update(&state.db, id, &updated).await?;

    state.rebuild_affected_rule_groups("rate_limit", id).await;
    state
        .rebuild_affected_domain_acl_rules("rate_limit", id)
        .await;

    state
        .audit(
            "rate_limit_update",
            &updated.name,
            &format!(
                "id={}, scope={}, rpm={}",
                id, updated.scope, updated.requests_per_minute
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

pub async fn delete(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = rate_limit_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    let direct_count = route_acl_rules_dao::count_by_rule(&state.db, "rate_limit", id)
        .await
        .unwrap_or(0);
    let group_count = rule_groups_dao::count_group_items_by_rule(&state.db, "rate_limit", id)
        .await
        .unwrap_or(0);
    let location_count = location_acl_rules_dao::count_by_rule(&state.db, "rate_limit", id)
        .await
        .unwrap_or(0);

    if direct_count > 0 || group_count > 0 || location_count > 0 {
        let mut refs = Vec::new();
        if direct_count > 0
            && let Ok(domains) =
                route_acl_rules_dao::list_domains_by_rule(&state.db, "rate_limit", id).await
        {
            refs.push(format!("路由直接绑定: {}", domains.join(", ")));
        }
        if group_count > 0
            && let Ok(groups) =
                rule_groups_dao::list_groups_by_rule(&state.db, "rate_limit", id).await
        {
            refs.push(format!("规则组引用: {}", groups.join(", ")));
        }
        if location_count > 0
            && let Ok(domains) =
                location_acl_rules_dao::list_domains_by_rule(&state.db, "rate_limit", id).await
        {
            refs.push(format!("子路径绑定: {}", domains.join(", ")));
        }
        return Err(CoreError::BadRequest(format!(
            "该规则正在被使用，无法删除。请先解绑后再删除。引用: {}",
            refs.join("; ")
        ))
        .into());
    }

    rate_limit_rules_dao::delete(&state.db, id).await?;

    state
        .audit(
            "rate_limit_delete",
            &existing.name,
            &format!("id={}, scope={}", id, existing.scope),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
