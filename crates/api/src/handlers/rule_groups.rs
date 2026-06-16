use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_db::dao::{
    access_rules_dao, basic_auth_rules_dao, location_acl_rules_dao, rate_limit_rules_dao,
    rule_groups_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct DomainQuery {
    pub domain: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: Option<String>,
    pub deny_action: Option<String>,
    pub enabled: Option<bool>,
    pub items: Option<Vec<GroupItemInput>>,
}

#[derive(Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct GroupItemInput {
    pub section: String,
    pub rule_type: String,
    pub rule_id: i64,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub deny_action: Option<String>,
    pub enabled: Option<bool>,
    pub items: Option<Vec<GroupItemInput>>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct BindGroupRequest {
    pub domain: String,
    pub group_ids: Vec<i64>,
}

pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let groups = rule_groups_dao::list_groups(&state.db).await?;

    let mut result = Vec::new();
    for g in &groups {
        let gid = g.id.unwrap_or(0);
        let items = rule_groups_dao::list_group_items(&state.db, gid)
            .await
            .unwrap_or_default();
        let route_binding_count = rule_groups_dao::count_route_bindings_by_group(&state.db, gid)
            .await
            .unwrap_or(0);
        result.push(json!({
            "id": g.id,
            "name": g.name,
            "description": g.description,
            "deny_action": g.deny_action,
            "enabled": g.enabled,
            "route_binding_count": route_binding_count,
            "items": items.iter().map(|i| json!({
                "id": i.id,
                "section": i.section,
                "rule_type": i.rule_type,
                "rule_id": i.rule_id,
            })).collect::<Vec<_>>(),
        }));
    }

    Ok(Json(json!({ "groups": result })))
}

pub async fn get_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let group = rule_groups_dao::get_group(&state.db, id)
        .await
        .map_err(ApiError::from)?;
    let items = rule_groups_dao::list_group_items(&state.db, id)
        .await
        .unwrap_or_default();

    Ok(Json(json!({
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "deny_action": group.deny_action,
        "enabled": group.enabled,
        "items": items.iter().map(|i| json!({
            "id": i.id,
            "section": i.section,
            "rule_type": i.rule_type,
            "rule_id": i.rule_id,
        })).collect::<Vec<_>>(),
    })))
}

pub async fn create_group(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<CreateGroupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.name.trim().is_empty() {
        return Err(CoreError::BadRequest("规则组名称不能为空".to_string()).into());
    }

    let deny_action = body.deny_action.unwrap_or_else(|| "403".to_string());
    if deny_action != "403" && deny_action != "444" {
        return Err(CoreError::BadRequest("deny_action 必须是 403 或 444".to_string()).into());
    }

    if let Some(ref items) = body.items {
        for item in items {
            validate_item(&state, item).await?;
        }
    }

    let id = rule_groups_dao::create_group(
        &state.db,
        body.name.trim(),
        body.description.as_deref(),
        &deny_action,
        body.enabled.unwrap_or(true),
    )
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE constraint") {
            CoreError::BadRequest("规则组名称已存在".to_string())
        } else {
            e
        }
    })?;

    if let Some(ref items) = body.items {
        let item_tuples: Vec<(String, String, i64)> = items
            .iter()
            .map(|i| (i.section.clone(), i.rule_type.clone(), i.rule_id))
            .collect();
        rule_groups_dao::set_group_items(&state.db, id, &item_tuples).await?;
    }

    state.rebuild_rule_group_checkers(id).await;

    state
        .audit(
            "rule_group_create",
            &format!("id={}", id),
            &format!("name={}", body.name),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "id": id })))
}

pub async fn update_group(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
    Json(body): Json<UpdateGroupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = rule_groups_dao::get_group(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    if let Some(ref name) = body.name
        && name.trim().is_empty()
    {
        return Err(CoreError::BadRequest("规则组名称不能为空".to_string()).into());
    }

    if let Some(ref deny_action) = body.deny_action
        && deny_action != "403"
        && deny_action != "444"
    {
        return Err(CoreError::BadRequest("deny_action 必须是 403 或 444".to_string()).into());
    }

    if let Some(ref items) = body.items {
        for item in items {
            validate_item(&state, item).await?;
        }
    }

    rule_groups_dao::update_group(
        &state.db,
        id,
        body.name.as_deref(),
        body.description.as_deref(),
        body.deny_action.as_deref(),
        body.enabled,
    )
    .await?;

    if let Some(ref items) = body.items {
        let item_tuples: Vec<(String, String, i64)> = items
            .iter()
            .map(|i| (i.section.clone(), i.rule_type.clone(), i.rule_id))
            .collect();
        rule_groups_dao::set_group_items(&state.db, id, &item_tuples).await?;
    }

    state.rebuild_rule_group_checkers(id).await;

    state
        .audit(
            "rule_group_update",
            &format!("id={}", id),
            &format!("name={}", body.name.unwrap_or(existing.name)),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = rule_groups_dao::get_group(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    let route_binding_count = rule_groups_dao::count_route_bindings_by_group(&state.db, id)
        .await
        .unwrap_or(0);
    let location_binding_count =
        location_acl_rules_dao::count_location_bindings_by_group(&state.db, id)
            .await
            .unwrap_or(0);
    if route_binding_count > 0 || location_binding_count > 0 {
        let mut details = Vec::new();
        if route_binding_count > 0 {
            if let Ok(domains) = rule_groups_dao::list_domains_by_group(&state.db, id).await {
                details.push(format!("SNI级绑定: {}", domains.join(", ")));
            }
        }
        if location_binding_count > 0 {
            if let Ok(domains) =
                location_acl_rules_dao::list_domains_by_location_group(&state.db, id).await
            {
                details.push(format!("子路径绑定: {}", domains.join(", ")));
            }
        }
        return Err(CoreError::BadRequest(format!(
            "该规则组正在被使用，无法删除。请先解绑后再删除。{}",
            details.join("；")
        ))
        .into());
    }

    rule_groups_dao::delete_group(&state.db, id).await?;

    state.shared.rule_group_checkers.remove(&id);

    state
        .audit(
            "rule_group_delete",
            &format!("id={}", id),
            &format!("name={}", existing.name),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

pub async fn list_route_groups(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DomainQuery>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let bindings = rule_groups_dao::list_route_groups(&state.db, &query.domain).await?;

    let mut result = Vec::new();
    for b in &bindings {
        if let Ok(group) = rule_groups_dao::get_group(&state.db, b.group_id).await {
            result.push(json!({
                "id": b.id,
                "group_id": b.group_id,
                "group_name": group.name,
            }));
        }
    }

    Ok(Json(json!({ "bindings": result })))
}

pub async fn bind_route_groups(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<BindGroupRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = body.domain.clone();

    if let Some(checkers) = state.shared.domain_acl_rules.get(&domain)
        && !checkers.is_empty()
    {
        return Err(CoreError::BadRequest(
            "该域名已绑定单条ACL规则，不能同时绑定规则组，请先解绑单条规则".to_string(),
        )
        .into());
    }

    rule_groups_dao::set_route_groups(&state.db, &domain, &body.group_ids).await?;

    state.rebuild_rule_group_checker_for_domain(&domain).await;

    state
        .audit(
            "rule_group_bind",
            &domain,
            &format!("group_ids={:?}", body.group_ids),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

async fn validate_item(state: &Arc<AppState>, item: &GroupItemInput) -> Result<(), ApiError> {
    if !["include", "exclude", "require"].contains(&item.section.as_str()) {
        return Err(
            CoreError::BadRequest("section 必须是 include/exclude/require".to_string()).into(),
        );
    }
    if !["ip_access", "basic_auth", "rate_limit"].contains(&item.rule_type.as_str()) {
        return Err(CoreError::BadRequest(
            "rule_type 必须是 ip_access/basic_auth/rate_limit".to_string(),
        )
        .into());
    }
    let exists = match item.rule_type.as_str() {
        "ip_access" => access_rules_dao::get_by_id(&state.db, item.rule_id)
            .await
            .is_ok(),
        "basic_auth" => basic_auth_rules_dao::get_by_id(&state.db, item.rule_id)
            .await
            .is_ok(),
        "rate_limit" => rate_limit_rules_dao::get_by_id(&state.db, item.rule_id)
            .await
            .is_ok(),
        _ => false,
    };
    if !exists {
        return Err(CoreError::BadRequest(format!(
            "rule_id {} 对应的 {} 规则不存在",
            item.rule_id, item.rule_type
        ))
        .into());
    }
    Ok(())
}
