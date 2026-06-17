use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_core::acl::AccessRule;
use mellona_core::{normalize_cidr, validate_cidr};
use mellona_db::dao::{
    access_rules_dao, location_acl_rules_dao, route_acl_rules_dao, rule_groups_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateAccessRuleRequest {
    pub name: String,
    pub rule_type: String,
    pub source: Option<String>,
    pub cidr: String,
    pub country_code: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateAccessRuleRequest {
    pub name: Option<String>,
    pub rule_type: Option<String>,
    pub source: Option<String>,
    pub cidr: Option<String>,
    pub country_code: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

fn validate_rule_type(rule_type: &str) -> Result<(), CoreError> {
    let valid_types = ["whitelist", "blacklist"];
    if !valid_types.contains(&rule_type) {
        return Err(CoreError::BadRequest(format!(
            "rule_type 必须是以下之一: {}",
            valid_types.join(", ")
        )));
    }
    Ok(())
}

fn validate_source(source: &str) -> Result<(), CoreError> {
    let valid_sources = ["manual", "geoip"];
    if !valid_sources.contains(&source) {
        return Err(CoreError::BadRequest(format!(
            "source 必须是以下之一: {}",
            valid_sources.join(", ")
        )));
    }
    Ok(())
}

fn validate_country_code(code: &str) -> Result<(), CoreError> {
    if code.is_empty() {
        return Err(CoreError::BadRequest("country_code 不能为空".to_string()));
    }
    if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(CoreError::BadRequest(
            "country_code 必须是2位字母国家代码 (如 CN, US)".to_string(),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct ListAccessRulesParams {
    pub source: Option<String>,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListAccessRulesParams>,
    _ip: RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = match params.source {
        Some(ref source) => {
            validate_source(source)?;
            access_rules_dao::list_by_source(&state.db, source).await?
        }
        None => access_rules_dao::list_all(&state.db).await?,
    };
    let mut result = Vec::new();
    for r in &rules {
        let rid = r.id.unwrap_or(0);
        let direct = route_acl_rules_dao::count_by_rule(&state.db, "ip_access", rid)
            .await
            .unwrap_or(0);
        let group = rule_groups_dao::count_group_items_by_rule(&state.db, "ip_access", rid)
            .await
            .unwrap_or(0);
        result.push(json!({
            "id": r.id,
            "name": r.name,
            "rule_type": r.rule_type,
            "source": r.source,
            "cidr": r.cidr,
            "country_code": r.country_code,
            "description": r.description,
            "enabled": r.enabled,
            "binding_count": direct + group,
        }));
    }
    Ok(Json(json!({ "rules": result })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<CreateAccessRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_rule_type(&body.rule_type)?;

    let source = body.source.unwrap_or_else(|| "manual".to_string());
    validate_source(&source)?;

    if body.name.trim().is_empty() {
        return Err(CoreError::BadRequest("规则名称不能为空".to_string()).into());
    }

    if source == "geoip" {
        if let Some(ref cc) = body.country_code {
            validate_country_code(cc)?;
        } else {
            return Err(
                CoreError::BadRequest("geoip 来源必须提供 country_code".to_string()).into(),
            );
        }
    }

    validate_cidr(&body.cidr).map_err(CoreError::BadRequest)?;
    let normalized_cidr = normalize_cidr(&body.cidr).map_err(CoreError::BadRequest)?;

    let rule = AccessRule {
        id: None,
        name: body.name.clone(),
        rule_type: body.rule_type.clone(),
        source: source.clone(),
        cidr: normalized_cidr,
        country_code: body.country_code.clone(),
        description: body.description,
        enabled: body.enabled.unwrap_or(true),
    };

    let id = access_rules_dao::insert(&state.db, &rule).await?;

    state.rebuild_affected_rule_groups("ip_access", id).await;
    state
        .rebuild_affected_domain_acl_rules("ip_access", id)
        .await;

    state
        .audit(
            "access_rule_create",
            &body.name,
            &format!(
                "source={}, rule_type={}, cidr={}",
                source, body.rule_type, body.cidr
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
    Json(body): Json<UpdateAccessRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = access_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    if let Some(ref rt) = body.rule_type {
        validate_rule_type(rt)?;
    }
    if let Some(ref s) = body.source {
        validate_source(s)?;
    }
    if let Some(ref name) = body.name
        && name.trim().is_empty()
    {
        return Err(CoreError::BadRequest("规则名称不能为空".to_string()).into());
    }
    if let Some(ref cc) = body.country_code {
        validate_country_code(cc)?;
    }
    if let Some(ref cidr) = body.cidr {
        validate_cidr(cidr).map_err(CoreError::BadRequest)?;
    }

    let normalized_cidr = match body.cidr {
        Some(ref cidr) => normalize_cidr(cidr).map_err(CoreError::BadRequest)?,
        None => existing.cidr.clone(),
    };

    let updated = AccessRule {
        id: Some(id),
        name: body.name.clone().unwrap_or(existing.name.clone()),
        rule_type: body.rule_type.unwrap_or(existing.rule_type),
        source: body.source.unwrap_or(existing.source),
        cidr: normalized_cidr,
        country_code: body.country_code.or(existing.country_code),
        description: body.description.or(existing.description),
        enabled: body.enabled.unwrap_or(existing.enabled),
    };

    access_rules_dao::update(&state.db, id, &updated).await?;

    state.rebuild_affected_rule_groups("ip_access", id).await;
    state
        .rebuild_affected_domain_acl_rules("ip_access", id)
        .await;

    state
        .audit(
            "access_rule_update",
            &updated.name,
            &format!(
                "id={}, source={}, cidr={}",
                id, updated.source, updated.cidr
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
    let existing = access_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    let direct_count = route_acl_rules_dao::count_by_rule(&state.db, "ip_access", id)
        .await
        .unwrap_or(0);
    let group_count = rule_groups_dao::count_group_items_by_rule(&state.db, "ip_access", id)
        .await
        .unwrap_or(0);
    let location_count = location_acl_rules_dao::count_by_rule(&state.db, "ip_access", id)
        .await
        .unwrap_or(0);

    if direct_count > 0 || group_count > 0 || location_count > 0 {
        let mut refs = Vec::new();
        if direct_count > 0
            && let Ok(domains) =
                route_acl_rules_dao::list_domains_by_rule(&state.db, "ip_access", id).await
        {
            refs.push(format!("路由直接绑定: {}", domains.join(", ")));
        }
        if group_count > 0
            && let Ok(groups) =
                rule_groups_dao::list_groups_by_rule(&state.db, "ip_access", id).await
        {
            refs.push(format!("规则组引用: {}", groups.join(", ")));
        }
        if location_count > 0
            && let Ok(domains) =
                location_acl_rules_dao::list_domains_by_rule(&state.db, "ip_access", id).await
        {
            refs.push(format!("子路径绑定: {}", domains.join(", ")));
        }
        return Err(CoreError::BadRequest(format!(
            "该规则正在被使用，无法删除。请先解绑后再删除。引用: {}",
            refs.join("; ")
        ))
        .into());
    }

    access_rules_dao::delete(&state.db, id).await?;

    state
        .audit(
            "access_rule_delete",
            &existing.name,
            &format!(
                "id={}, source={}, cidr={}",
                id, existing.source, existing.cidr
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
