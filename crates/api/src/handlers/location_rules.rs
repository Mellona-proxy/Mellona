use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_core::types::LocationRule;
use mellona_db::dao::location_rules_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CreateLocationRuleRequest {
    pub domain: String,
    pub path_pattern: String,
    #[serde(default = "default_match_type")]
    pub match_type: String,
    pub action: String,
    pub redirect_url: Option<String>,
    #[serde(default = "default_redirect_status")]
    pub redirect_status: u16,
    pub upstream: Option<String>,
    pub rewrite_pattern: Option<String>,
    pub rewrite_replacement: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// 路径级缓存覆盖：None=继承SNI级, Some(true)=启用, Some(false)=禁用
    pub cache_enabled: Option<bool>,
    /// 路径级缓存 TTL（秒）：None=继承SNI级
    pub cache_ttl_seconds: Option<u32>,
}

fn default_match_type() -> String {
    "prefix".to_string()
}
fn default_redirect_status() -> u16 {
    301
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub domain: Option<String>,
}

fn validate_action(action: &str, req: &CreateLocationRuleRequest) -> Result<(), CoreError> {
    match action {
        "redirect" => {
            if req.redirect_url.is_none() || req.redirect_url.as_deref().unwrap_or("").is_empty() {
                return Err(CoreError::BadRequest(
                    "redirect 动作必须指定 redirect_url".to_string(),
                ));
            }
            let valid_status = [301, 302, 307, 308];
            if !valid_status.contains(&req.redirect_status) {
                return Err(CoreError::BadRequest(format!(
                    "redirect_status 必须是以下之一: {}",
                    valid_status
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        "proxy" => {
            if req.upstream.is_none() || req.upstream.as_deref().unwrap_or("").is_empty() {
                return Err(CoreError::BadRequest(
                    "proxy 动作必须指定 upstream".to_string(),
                ));
            }
        }
        "rewrite" => {
            if req.rewrite_pattern.is_none()
                || req.rewrite_pattern.as_deref().unwrap_or("").is_empty()
            {
                return Err(CoreError::BadRequest(
                    "rewrite 动作必须指定 rewrite_pattern".to_string(),
                ));
            }
            if req.rewrite_replacement.is_none() {
                return Err(CoreError::BadRequest(
                    "rewrite 动作必须指定 rewrite_replacement".to_string(),
                ));
            }
            // 验证正则表达式是否合法
            if let Err(e) = regex::Regex::new(req.rewrite_pattern.as_deref().unwrap()) {
                return Err(CoreError::BadRequest(format!(
                    "rewrite_pattern 正则表达式无效: {}",
                    e
                )));
            }
        }
        "inherit" => {
            // 继承父路由：仅用于 ACL 拦截，流量仍走父路由 upstream
        }
        _ => {
            return Err(CoreError::BadRequest(format!(
                "action 必须是 redirect / proxy / rewrite / inherit 之一，收到: {}",
                action
            )));
        }
    }
    Ok(())
}

fn validate_match_type(match_type: &str) -> Result<(), CoreError> {
    let valid = ["prefix", "exact"];
    if !valid.contains(&match_type) {
        return Err(CoreError::BadRequest(format!(
            "match_type 必须是 {} 之一",
            valid.join("/")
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
        location_rules_dao::list_by_domain(&state.db, domain).await?
    } else {
        // 返回所有 Location 规则（按域名分组）
        let map = location_rules_dao::list_all_grouped(&state.db).await?;
        map.into_values().flatten().collect()
    };
    Ok(Json(json!({ "rules": rules })))
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<CreateLocationRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_match_type(&body.match_type)?;
    validate_action(&body.action, &body)?;

    if body.domain.is_empty() {
        return Err(CoreError::BadRequest("domain 不能为空".to_string()).into());
    }
    if body.path_pattern.is_empty() {
        return Err(CoreError::BadRequest("path_pattern 不能为空".to_string()).into());
    }
    if !body.path_pattern.starts_with('/') {
        return Err(CoreError::BadRequest("path_pattern 必须以 / 开头".to_string()).into());
    }

    if !state.shared.routes.contains_key(&body.domain) {
        return Err(CoreError::BadRequest(format!(
            "域名 '{}' 不存在于路由中，请先创建路由",
            body.domain
        ))
        .into());
    }

    // 同域名下 path_pattern + match_type 去重
    let existing = location_rules_dao::list_by_domain(&state.db, &body.domain)
        .await
        .unwrap_or_default();
    if existing
        .iter()
        .any(|r| r.path_pattern == body.path_pattern && r.match_type == body.match_type)
    {
        return Err(CoreError::BadRequest(format!(
            "该域名下已存在路径 '{}'（{}匹配）的子路由规则",
            body.path_pattern, body.match_type
        ))
        .into());
    }

    let rule = LocationRule {
        id: 0,
        domain: body.domain.clone(),
        path_pattern: body.path_pattern,
        match_type: body.match_type,
        action: body.action,
        redirect_url: body.redirect_url,
        redirect_status: body.redirect_status,
        upstream: body.upstream,
        rewrite_pattern: body.rewrite_pattern,
        rewrite_replacement: body.rewrite_replacement,
        enabled: body.enabled,
        priority: body.priority,
        acl_overrides: None,
        group_overrides: None,
        cache_enabled: body.cache_enabled,
        cache_ttl_seconds: body.cache_ttl_seconds,
        created_at: None,
        updated_at: None,
    };

    let id = location_rules_dao::insert(&state.db, &rule).await?;

    state.reload_location_rules(&body.domain).await;

    state
        .audit(
            "location_rule_create",
            &body.domain,
            &format!(
                "id={}, path={}, action={}",
                id, rule.path_pattern, rule.action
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
    Json(body): Json<CreateLocationRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_match_type(&body.match_type)?;
    validate_action(&body.action, &body)?;

    // 获取原规则
    let existing_rule = location_rules_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| CoreError::BadRequest("子路由规则不存在".to_string()))?;

    // 同域名下 path_pattern + match_type 去重（排除自身）
    let siblings = location_rules_dao::list_by_domain(&state.db, &existing_rule.domain)
        .await
        .unwrap_or_default();
    if siblings.iter().any(|r| {
        r.id != id && r.path_pattern == body.path_pattern && r.match_type == body.match_type
    }) {
        return Err(CoreError::BadRequest(format!(
            "该域名下已存在路径 '{}'（{}匹配）的子路由规则",
            body.path_pattern, body.match_type
        ))
        .into());
    }

    let rule = LocationRule {
        id,
        domain: String::new(), // domain 不可修改，从数据库获取
        path_pattern: body.path_pattern,
        match_type: body.match_type,
        action: body.action,
        redirect_url: body.redirect_url,
        redirect_status: body.redirect_status,
        upstream: body.upstream,
        rewrite_pattern: body.rewrite_pattern,
        rewrite_replacement: body.rewrite_replacement,
        enabled: body.enabled,
        priority: body.priority,
        acl_overrides: None,
        group_overrides: None,
        cache_enabled: body.cache_enabled,
        cache_ttl_seconds: body.cache_ttl_seconds,
        created_at: None,
        updated_at: None,
    };

    location_rules_dao::update(&state.db, id, &rule).await?;

    // 从数据库获取该规则所属域名，用于 reload
    if let Some(existing) = location_rules_dao::get_by_id(&state.db, id).await? {
        state.reload_location_rules(&existing.domain).await;
    }

    state
        .audit(
            "location_rule_update",
            "",
            &format!(
                "id={}, path={}, action={}",
                id, rule.path_pattern, rule.action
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
    // 先获取该规则所属域名，用于 reload
    let domain = location_rules_dao::get_by_id(&state.db, id)
        .await?
        .map(|r| r.domain);

    location_rules_dao::delete(&state.db, id).await?;

    if let Some(domain) = domain {
        state.reload_location_rules(&domain).await;
    }

    state
        .audit(
            "location_rule_delete",
            "",
            &format!("id={}", id),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}
