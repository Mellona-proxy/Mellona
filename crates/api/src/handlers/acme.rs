use axum::Json;
use axum::extract::{Path, Query, State};
use mellona_core::CoreError;
use mellona_core::types::{DomainQuery, IssueStatus};
use mellona_db::dao::settings_dao;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct IssueCertRequest {
    #[cfg_attr(feature = "swagger", schema(example = "example.com"))]
    pub domain: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct IssueCertDnsRequest {
    #[cfg_attr(feature = "swagger", schema(example = "example.com"))]
    pub domain: String,
    pub dns_provider_id: i64,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AcmeTokenRequest {
    #[cfg_attr(feature = "swagger", schema(example = "abc123token"))]
    pub token: String,
    #[cfg_attr(feature = "swagger", schema(example = "key_authorization_value"))]
    pub key_auth: String,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/certs/issue",
    request_body = IssueCertRequest,
    responses(
        (status = 200, description = "证书签发已提交"),
        (status = 400, description = "参数错误")
    )
))]
pub async fn issue(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueCertRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = req.domain.trim().to_string();
    mellona_core::types::validate_domain(&domain).map_err(CoreError::InvalidDomain)?;

    if let Some(s) = state.shared.issue_status.get(&domain)
        && *s == IssueStatus::Pending
    {
        return Ok(Json(json!({
            "status": "pending",
            "message": "正在签发中"
        })));
    }

    let email = settings_dao::get(&state.db, "acme_email").await?;
    if email.is_empty() {
        return Err(CoreError::BadRequest("请先在设置中填写 ACME 邮箱".to_string()).into());
    }

    state
        .shared
        .issue_status
        .insert(domain.clone(), IssueStatus::Pending);

    let domain_c = domain.clone();
    let shared = state.shared.clone();
    let db = state.db.clone();

    tokio::spawn(async move {
        match mellona_acme::issue_cert(&domain_c, &email, &shared, &db).await {
            Ok(_) => {
                tracing::info!(domain = %domain_c, "证书签发成功");
                shared
                    .issue_status
                    .insert(domain_c.clone(), IssueStatus::Success);
                shared.event_bus.emit(mellona_core::Event::new(
                    "cert_issue",
                    &domain_c,
                    "success (HTTP-01)",
                ));
            }
            Err(e) => {
                tracing::error!(domain = %domain_c, error = %e, "证书签发失败");
                shared
                    .issue_status
                    .insert(domain_c.clone(), IssueStatus::Failed(e.to_string()));
                shared.event_bus.emit(mellona_core::Event::new(
                    "cert_issue",
                    &domain_c,
                    &format!("failed (HTTP-01): {}", e),
                ));
            }
        }

        let status_map = shared.issue_status.clone();
        let d = domain_c.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            if let Some(e) = status_map.get(&d)
                && matches!(e.value(), IssueStatus::Success | IssueStatus::Failed(_))
            {
                drop(e);
                status_map.remove(&d);
            }
        });
    });

    Ok(Json(json!({
        "status": "pending",
        "domain": domain
    })))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/certs/status",
    params(DomainQuery),
    responses(
        (status = 200, description = "获取证书签发状态")
    )
))]
pub async fn status(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DomainQuery>,
) -> Json<serde_json::Value> {
    let domain = query.domain;
    match state.shared.issue_status.get(&domain) {
        None => Json(json!({"status": "unknown"})),
        Some(s) => match s.value() {
            IssueStatus::Pending => Json(json!({"status": "pending"})),
            IssueStatus::Success => Json(json!({"status": "success"})),
            IssueStatus::Failed(reason) => Json(json!({
                "status": "failed",
                "reason": reason
            })),
        },
    }
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/acme/token",
    request_body = AcmeTokenRequest,
    responses(
        (status = 200, description = "ACME token 注入成功")
    )
))]
pub async fn create_token(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AcmeTokenRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if req.token.trim().is_empty() {
        return Err(CoreError::BadRequest("ACME token 不能为空".to_string()).into());
    }
    if req.key_auth.trim().is_empty() {
        return Err(CoreError::BadRequest("ACME key_auth 不能为空".to_string()).into());
    }

    state
        .shared
        .acme_tokens
        .insert(req.token.clone(), req.key_auth);
    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    delete,
    path = "/api/acme/token/{token}",
    params(
        ("token" = String, Path, description = "ACME token")
    ),
    responses(
        (status = 200, description = "ACME token 删除成功")
    )
))]
pub async fn delete_token(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Json<serde_json::Value> {
    state.shared.acme_tokens.remove(&token);
    Json(json!({"ok": true}))
}

pub async fn issue_dns(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueCertDnsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = req.domain.trim().to_string();
    mellona_core::types::validate_domain(&domain).map_err(CoreError::InvalidDomain)?;

    if let Some(s) = state.shared.issue_status.get(&domain)
        && *s == IssueStatus::Pending
    {
        return Ok(Json(json!({
            "status": "pending",
            "message": "正在签发中"
        })));
    }

    let email = settings_dao::get(&state.db, "acme_email").await?;
    if email.is_empty() {
        return Err(CoreError::BadRequest("请先在设置中填写 ACME 邮箱".to_string()).into());
    }

    let provider =
        mellona_db::dao::dns_providers_dao::get_by_id(&state.db, req.dns_provider_id).await?;
    if provider.is_none() {
        return Err(CoreError::NotFound("DNS Provider 不存在".to_string()).into());
    }
    let provider = provider.unwrap();
    if !provider.enabled {
        return Err(CoreError::BadRequest("DNS Provider 已禁用".to_string()).into());
    }

    state
        .shared
        .issue_status
        .insert(domain.clone(), IssueStatus::Pending);

    let domain_c = domain.clone();
    let shared = state.shared.clone();
    let db = state.db.clone();
    let dns_provider_id = req.dns_provider_id;

    tokio::spawn(async move {
        match mellona_acme::issue_cert_dns(&domain_c, &email, dns_provider_id, &shared, &db).await {
            Ok(_) => {
                tracing::info!(domain = %domain_c, "证书签发成功 (DNS-01)");
                shared
                    .issue_status
                    .insert(domain_c.clone(), IssueStatus::Success);
                shared.event_bus.emit(mellona_core::Event::new(
                    "cert_issue",
                    &domain_c,
                    "success (DNS-01)",
                ));
            }
            Err(e) => {
                tracing::error!(domain = %domain_c, error = %e, "证书签发失败 (DNS-01)");
                shared
                    .issue_status
                    .insert(domain_c.clone(), IssueStatus::Failed(e.to_string()));
                shared.event_bus.emit(mellona_core::Event::new(
                    "cert_issue",
                    &domain_c,
                    &format!("failed (DNS-01): {}", e),
                ));
            }
        }

        let status_map = shared.issue_status.clone();
        let d = domain_c.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            if let Some(e) = status_map.get(&d)
                && matches!(e.value(), IssueStatus::Success | IssueStatus::Failed(_))
            {
                drop(e);
                status_map.remove(&d);
            }
        });
    });

    Ok(Json(json!({
        "status": "pending",
        "domain": domain,
        "challenge_type": "dns-01"
    })))
}
