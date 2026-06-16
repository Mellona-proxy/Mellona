use axum::Json;
use axum::extract::{Path, State};
use mellona_core::CoreError;
use mellona_core::basic_auth::{BasicAuthRule, hash_password};
use mellona_db::dao::{
    basic_auth_rules_dao, location_acl_rules_dao, route_acl_rules_dao, rule_groups_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateBasicAuthRequest {
    pub name: String,
    pub username: String,
    pub password: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateBasicAuthRequest {
    pub name: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = basic_auth_rules_dao::list_all(&state.db).await?;
    let mut safe_rules = Vec::new();
    for r in &rules {
        let rid = r.id.unwrap_or(0);
        let direct = route_acl_rules_dao::count_by_rule(&state.db, "basic_auth", rid)
            .await
            .unwrap_or(0);
        let group = rule_groups_dao::count_group_items_by_rule(&state.db, "basic_auth", rid)
            .await
            .unwrap_or(0);
        safe_rules.push(json!({
            "id": r.id,
            "name": r.name,
            "username": r.username,
            "enabled": r.enabled,
            "binding_count": direct + group,
        }));
    }
    Ok(Json(json!({ "rules": safe_rules })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<CreateBasicAuthRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.username.trim().is_empty() {
        return Err(CoreError::BadRequest("用户名不能为空".to_string()).into());
    }
    if body.name.trim().is_empty() {
        return Err(CoreError::BadRequest("规则名称不能为空".to_string()).into());
    }
    if body.password.len() < 4 {
        return Err(CoreError::BadRequest("密码长度至少4位".to_string()).into());
    }

    let password_hash = hash_password(&body.password).map_err(CoreError::Internal)?;

    let rule = BasicAuthRule {
        id: None,
        name: body.name.clone(),
        username: body.username.clone(),
        password_hash,
        enabled: body.enabled.unwrap_or(true),
    };

    let id = basic_auth_rules_dao::insert(&state.db, &rule).await?;

    state.rebuild_affected_rule_groups("basic_auth", id).await;
    state
        .rebuild_affected_domain_acl_rules("basic_auth", id)
        .await;

    state
        .audit(
            "basic_auth_create",
            &body.name,
            &format!("username={}", body.username),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "id": id })))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
    Json(body): Json<UpdateBasicAuthRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = basic_auth_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    if let Some(ref u) = body.username
        && u.trim().is_empty()
    {
        return Err(CoreError::BadRequest("用户名不能为空".to_string()).into());
    }
    if let Some(ref p) = body.password
        && p.len() < 4
    {
        return Err(CoreError::BadRequest("密码长度至少4位".to_string()).into());
    }

    let password_hash = match body.password {
        Some(ref p) => hash_password(p).map_err(CoreError::Internal)?,
        None => existing.password_hash.clone(),
    };

    let updated = BasicAuthRule {
        id: Some(id),
        name: body.name.unwrap_or(existing.name),
        username: body.username.unwrap_or(existing.username),
        password_hash,
        enabled: body.enabled.unwrap_or(existing.enabled),
    };

    basic_auth_rules_dao::update(&state.db, id, &updated).await?;

    state.rebuild_affected_rule_groups("basic_auth", id).await;
    state
        .rebuild_affected_domain_acl_rules("basic_auth", id)
        .await;

    state
        .audit(
            "basic_auth_update",
            &updated.name,
            &format!("id={}, username={}", id, updated.username),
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
    let existing = basic_auth_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    let direct_count = route_acl_rules_dao::count_by_rule(&state.db, "basic_auth", id)
        .await
        .unwrap_or(0);
    let group_count = rule_groups_dao::count_group_items_by_rule(&state.db, "basic_auth", id)
        .await
        .unwrap_or(0);
    let location_count = location_acl_rules_dao::count_by_rule(&state.db, "basic_auth", id)
        .await
        .unwrap_or(0);

    if direct_count > 0 || group_count > 0 || location_count > 0 {
        let mut refs = Vec::new();
        if direct_count > 0
            && let Ok(domains) =
                route_acl_rules_dao::list_domains_by_rule(&state.db, "basic_auth", id).await
        {
            refs.push(format!("路由直接绑定: {}", domains.join(", ")));
        }
        if group_count > 0
            && let Ok(groups) =
                rule_groups_dao::list_groups_by_rule(&state.db, "basic_auth", id).await
        {
            refs.push(format!("规则组引用: {}", groups.join(", ")));
        }
        if location_count > 0
            && let Ok(domains) =
                location_acl_rules_dao::list_domains_by_rule(&state.db, "basic_auth", id).await
        {
            refs.push(format!("子路径绑定: {}", domains.join(", ")));
        }
        return Err(CoreError::BadRequest(format!(
            "该规则正在被使用，无法删除。请先解绑后再删除。引用: {}",
            refs.join("; ")
        ))
        .into());
    }

    basic_auth_rules_dao::delete(&state.db, id).await?;

    state
        .audit(
            "basic_auth_delete",
            &existing.name,
            &format!("id={}, username={}", id, existing.username),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
