use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_db::dao::{
    access_rules_dao, basic_auth_rules_dao, location_acl_rules_dao, location_rules_dao,
    rate_limit_rules_dao, rule_groups_dao,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize, Debug)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct BindLocationAclRuleRequest {
    pub location_rule_id: i64,
    pub rule_type: String,
    pub rule_id: i64,
    pub deny_action: Option<String>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub location_rule_id: Option<i64>,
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
    let rules = if let Some(location_rule_id) = query.location_rule_id {
        location_acl_rules_dao::list_by_location(&state.db, location_rule_id).await?
    } else {
        // 无参数时返回空列表
        vec![]
    };
    Ok(Json(json!({ "rules": rules })))
}

pub async fn bind(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<BindLocationAclRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_rule_type(&body.rule_type)?;

    let deny_action = body.deny_action.unwrap_or_else(|| "444".to_string());
    validate_deny_action(&deny_action)?;

    // 验证 location rule 存在
    let location = location_rules_dao::get_by_id(&state.db, body.location_rule_id)
        .await?
        .ok_or_else(|| {
            CoreError::NotFound(format!("Location 规则 {} 不存在", body.location_rule_id))
        })?;

    // 验证 rule_id 对应的 ACL 规则存在且启用
    validate_rule_exists(&state, &body.rule_type, body.rule_id).await?;

    // 清除旧的规则组绑定（互斥：单规则和规则组不能共存）
    location_acl_rules_dao::set_location_groups(&state.db, body.location_rule_id, &[]).await?;

    let id = location_acl_rules_dao::insert(
        &state.db,
        body.location_rule_id,
        &body.rule_type,
        body.rule_id,
        &deny_action,
    )
    .await?;

    // 重新加载该域名下的 Location 规则（含 ACL 覆盖）
    state.reload_location_rules(&location.domain).await;

    state
        .audit(
            "location_acl_bind",
            &location.domain,
            &format!(
                "location_id={}, rule_type={}, rule_id={}, deny_action={}",
                body.location_rule_id, body.rule_type, body.rule_id, deny_action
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
    // 查找该 ACL 绑定所属的 location_rule_id
    let location_rule_id = location_acl_rules_dao::get_location_rule_id(&state.db, id).await?;

    location_acl_rules_dao::delete(&state.db, id).await?;

    // 重新加载该域名下的 Location 规则
    if let Some(loc_id) = location_rule_id {
        if let Some(loc) = location_rules_dao::get_by_id(&state.db, loc_id).await? {
            state.reload_location_rules(&loc.domain).await;
        }
    }

    state
        .audit(
            "location_acl_unbind",
            "",
            &format!("id={}", id),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

/// 验证 rule_id 对应的 ACL 规则存在且启用
async fn validate_rule_exists(
    state: &AppState,
    rule_type: &str,
    rule_id: i64,
) -> Result<(), ApiError> {
    match rule_type {
        "ip_access" => {
            let rules = access_rules_dao::list_all(&state.db)
                .await
                .map_err(ApiError::from)?;
            let rule = rules
                .iter()
                .find(|r| r.id == Some(rule_id))
                .ok_or_else(|| CoreError::NotFound(format!("IP 访问规则 {} 不存在", rule_id)))?;
            if !rule.enabled {
                return Err(ApiError::from(CoreError::BadRequest(format!(
                    "IP 访问规则 {} 已禁用",
                    rule_id
                ))));
            }
        }
        "basic_auth" => {
            let rules = basic_auth_rules_dao::list_all(&state.db)
                .await
                .map_err(ApiError::from)?;
            let rule = rules
                .iter()
                .find(|r| r.id == Some(rule_id))
                .ok_or_else(|| {
                    CoreError::NotFound(format!("Basic Auth 规则 {} 不存在", rule_id))
                })?;
            if !rule.enabled {
                return Err(ApiError::from(CoreError::BadRequest(format!(
                    "Basic Auth 规则 {} 已禁用",
                    rule_id
                ))));
            }
        }
        "rate_limit" => {
            let rules = rate_limit_rules_dao::list_all(&state.db)
                .await
                .map_err(ApiError::from)?;
            let rule = rules
                .iter()
                .find(|r| r.id == Some(rule_id))
                .ok_or_else(|| CoreError::NotFound(format!("限流规则 {} 不存在", rule_id)))?;
            if !rule.enabled {
                return Err(ApiError::from(CoreError::BadRequest(format!(
                    "限流规则 {} 已禁用",
                    rule_id
                ))));
            }
        }
        _ => {}
    }
    Ok(())
}

// ========== Location ACL 原子替换（单规则 + 规则组互斥） ==========

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ReplaceLocationAclRequest {
    pub location_rule_id: i64,
    /// 单规则绑定：rule_type + rule_id + deny_action
    pub rule: Option<BindLocationAclRuleRequest>,
    /// 规则组绑定：group_ids
    pub group_ids: Option<Vec<i64>>,
}

/// 原子替换 Location 的 ACL 配置（单规则和规则组互斥，一次调用完成）
pub async fn replace(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<ReplaceLocationAclRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 验证 location rule 存在
    let location = location_rules_dao::get_by_id(&state.db, body.location_rule_id)
        .await?
        .ok_or_else(|| {
            CoreError::NotFound(format!("Location 规则 {} 不存在", body.location_rule_id))
        })?;

    // 先清除所有旧绑定（单规则 + 规则组）
    location_acl_rules_dao::delete_by_location(&state.db, body.location_rule_id).await?;
    location_acl_rules_dao::set_location_groups(&state.db, body.location_rule_id, &[]).await?;

    // 按模式写入新绑定
    if let Some(rule) = &body.rule {
        validate_rule_type(&rule.rule_type)?;
        let deny_action = rule.deny_action.as_deref().unwrap_or("444").to_string();
        validate_deny_action(&deny_action)?;
        validate_rule_exists(&state, &rule.rule_type, rule.rule_id).await?;
        location_acl_rules_dao::insert(
            &state.db,
            body.location_rule_id,
            &rule.rule_type,
            rule.rule_id,
            &deny_action,
        )
        .await?;
    } else if let Some(group_ids) = &body.group_ids {
        if !group_ids.is_empty() {
            // 验证每个规则组 ID 存在且启用
            for &group_id in group_ids {
                let group = rule_groups_dao::get_group(&state.db, group_id).await?;
                if !group.enabled {
                    return Err(CoreError::BadRequest(format!(
                        "规则组 {} 已禁用，无法绑定",
                        group_id
                    ))
                    .into());
                }
            }
            location_acl_rules_dao::set_location_groups(
                &state.db,
                body.location_rule_id,
                group_ids,
            )
            .await?;
        }
    }

    // 重新加载该域名下的 Location 规则
    state.reload_location_rules(&location.domain).await;

    state
        .audit(
            "location_acl_replace",
            &location.domain,
            &format!(
                "location_id={}, rule={:?}, group_ids={:?}",
                body.location_rule_id, body.rule, body.group_ids
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

// ========== Location 规则组绑定 ==========

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct SetLocationGroupsRequest {
    pub location_rule_id: i64,
    pub group_ids: Vec<i64>,
}

pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    _ip: RealIp,
    Query(query): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let bindings = if let Some(location_rule_id) = query.location_rule_id {
        location_acl_rules_dao::list_location_groups(&state.db, location_rule_id).await?
    } else {
        vec![]
    };
    Ok(Json(json!({ "bindings": bindings })))
}

pub async fn set_groups(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<SetLocationGroupsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 验证 location rule 存在
    let location = location_rules_dao::get_by_id(&state.db, body.location_rule_id)
        .await?
        .ok_or_else(|| {
            CoreError::NotFound(format!("Location 规则 {} 不存在", body.location_rule_id))
        })?;

    // 验证每个规则组 ID 存在且启用
    for &group_id in &body.group_ids {
        let group = rule_groups_dao::get_group(&state.db, group_id).await?;
        if !group.enabled {
            return Err(
                CoreError::BadRequest(format!("规则组 {} 已禁用，无法绑定", group_id)).into(),
            );
        }
    }

    // 清除旧的单规则 ACL 绑定（互斥：单规则和规则组不能共存）
    location_acl_rules_dao::delete_by_location(&state.db, body.location_rule_id).await?;

    location_acl_rules_dao::set_location_groups(&state.db, body.location_rule_id, &body.group_ids)
        .await?;

    // 重新加载该域名下的 Location 规则（含规则组覆盖）
    state.reload_location_rules(&location.domain).await;

    state
        .audit(
            "location_groups_set",
            &location.domain,
            &format!(
                "location_id={}, group_ids={:?}",
                body.location_rule_id, body.group_ids
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
