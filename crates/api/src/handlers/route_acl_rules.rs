use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_db::dao::route_acl_rules_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct BindRouteAclRuleRequest {
    pub rule_type: String,
    pub rule_id: i64,
    pub deny_action: Option<String>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub domain: Option<String>,
}

fn validate_rule_type(rule_type: &str) -> Result<(), CoreError> {
    let valid = ["ip_access", "basic_auth", "rate_limit"];
    if !valid.contains(&rule_type) {
        return Err(CoreError::BadRequest(format!(
            "rule_type 必须是以下之一: {}",
            valid.join(", ")
        )));
    }
    Ok(())
}

fn validate_deny_action(action: &str) -> Result<(), CoreError> {
    let valid = ["403", "444"];
    if !valid.contains(&action) {
        return Err(CoreError::BadRequest(format!(
            "deny_action 必须是以下之一: {}",
            valid.join(", ")
        )));
    }
    Ok(())
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    _ip: RealIp,
    Query(query): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = if let Some(domain) = &query.domain {
        route_acl_rules_dao::list_by_domain(&state.db, domain).await?
    } else {
        route_acl_rules_dao::list_all(&state.db).await?
    };
    Ok(Json(json!({ "rules": rules })))
}

pub async fn bind(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(domain): Path<String>,
    Json(body): Json<BindRouteAclRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_rule_type(&body.rule_type)?;

    let deny_action = body.deny_action.unwrap_or_else(|| "444".to_string());
    validate_deny_action(&deny_action)?;

    if !state.shared.routes.contains_key(&domain) {
        return Err(CoreError::BadRequest(format!(
            "域名 '{}' 不存在于路由中，请先创建路由",
            domain
        ))
        .into());
    }

    if let Some(group_ids) = state.shared.domain_rule_groups.get(&domain)
        && !group_ids.is_empty()
    {
        return Err(CoreError::BadRequest(
            "该域名已绑定规则组，不能同时绑定单条规则，请先解绑规则组".to_string(),
        )
        .into());
    }

    let id = route_acl_rules_dao::bind(
        &state.db,
        &domain,
        &body.rule_type,
        body.rule_id,
        &deny_action,
    )
    .await?;

    state.rebuild_domain_acl_rules(&domain).await;

    state
        .audit(
            "route_acl_bind",
            &domain,
            &format!(
                "rule_type={}, rule_id={}, deny_action={}",
                body.rule_type, body.rule_id, deny_action
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "id": id })))
}

pub async fn unbind(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = route_acl_rules_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| CoreError::NotFound("绑定关系不存在".to_string()))?;

    let domain = existing.domain.clone();

    route_acl_rules_dao::unbind(&state.db, id).await?;

    state.rebuild_domain_acl_rules(&domain).await;

    state
        .audit(
            "route_acl_unbind",
            &domain,
            &format!(
                "id={}, rule_type={}, rule_id={}",
                id, existing.rule_type, existing.rule_id
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

pub async fn set_rules(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(domain): Path<String>,
    Json(body): Json<Vec<BindRouteAclRuleRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.len() > 1 {
        return Err(CoreError::BadRequest(
            "单规则直接绑定最多1条，2条及以上请使用规则组".to_string(),
        )
        .into());
    }

    for item in &body {
        validate_rule_type(&item.rule_type)?;
        let deny_action = item.deny_action.as_deref().unwrap_or("444");
        validate_deny_action(deny_action)?;
    }

    if !state.shared.routes.contains_key(&domain) {
        return Err(CoreError::BadRequest(format!(
            "域名 '{}' 不存在于路由中，请先创建路由",
            domain
        ))
        .into());
    }

    if let Some(group_ids) = state.shared.domain_rule_groups.get(&domain)
        && !group_ids.is_empty()
    {
        return Err(CoreError::BadRequest(
            "该域名已绑定规则组，不能同时绑定单条规则，请先解绑规则组".to_string(),
        )
        .into());
    }

    let rules: Vec<(String, i64, String)> = body
        .iter()
        .map(|item| {
            let deny_action = item.deny_action.as_deref().unwrap_or("444").to_string();
            (item.rule_type.clone(), item.rule_id, deny_action)
        })
        .collect();

    route_acl_rules_dao::set_route_acl_rules(&state.db, &domain, &rules).await?;

    state.rebuild_domain_acl_rules(&domain).await;

    state
        .audit(
            "route_acl_set",
            &domain,
            &format!("rules_count={}", rules.len()),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
