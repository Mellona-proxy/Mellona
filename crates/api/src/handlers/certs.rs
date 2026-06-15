use axum::Json;
use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::Response;
use mellona_core::path_util;
use mellona_core::types::{CertEntry, DomainQuery, ListParams, PagedResponse};
use mellona_db::dao::{certs_dao, routes_dao};
use serde::Deserialize;
use serde_json::json;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UploadCertRequest {
    #[cfg_attr(feature = "swagger", schema(example = "example.com"))]
    pub domain: String,
    #[cfg_attr(
        feature = "swagger",
        schema(example = "/etc/certs/example.com/fullchain.pem")
    )]
    pub cert_path: String,
    #[cfg_attr(
        feature = "swagger",
        schema(example = "/etc/certs/example.com/privkey.pem")
    )]
    pub key_path: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct UpdateCertRequest {
    /// 是否自动续签
    pub auto_renew: Option<bool>,
    /// 续签提前天数（最小1天）
    pub renew_before_days: Option<u32>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/certs",
    params(ListParams),
    responses(
        (status = 200, description = "获取证书列表")
    )
))]
pub async fn list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Result<Json<PagedResponse<CertEntry>>, ApiError> {
    let certs = certs_dao::list_all(&state.db).await?;

    let keyword = params.keyword().map(String::from);
    if let Some(ref kw) = keyword {
        let kw_lower = kw.to_lowercase();
        Ok(Json(PagedResponse::new_filtered(certs, &params, |c| {
            c.domain.to_lowercase().contains(&kw_lower)
        })))
    } else {
        Ok(Json(PagedResponse::new(certs, &params)))
    }
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/certs/upload",
    request_body = UploadCertRequest,
    responses(
        (status = 200, description = "证书上传成功"),
        (status = 400, description = "证书加载失败")
    )
))]
pub async fn upload(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<UploadCertRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    path_util::validate_cert_path(&req.cert_path).map_err(mellona_core::CoreError::BadRequest)?;
    path_util::validate_cert_path(&req.key_path).map_err(mellona_core::CoreError::BadRequest)?;

    mellona_core::types::validate_domain(&req.domain)
        .map_err(|e| mellona_core::CoreError::BadRequest(format!("域名格式无效: {}", e)))?;

    let (leaf, chain, key) = mellona_core::SharedState::load_cert(&req.cert_path, &req.key_path)
        .map_err(|e| mellona_core::CoreError::BadRequest(format!("证书加载失败: {}", e)))?;

    let meta = mellona_core::SharedState::extract_cert_meta(&leaf)
        .map_err(|e| mellona_core::CoreError::Internal(format!("提取证书元数据失败: {}", e)))?;

    state
        .shared
        .certs
        .insert(req.domain.clone(), (leaf, chain, key));

    if let Some(mut entry) = state.shared.routes.get_mut(&req.domain) {
        entry.ssl_enabled = true;
        entry.cert_path = Some(req.cert_path.clone());
        entry.key_path = Some(req.key_path.clone());
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = routes_dao::update(&state.db, &req.domain, &updated).await {
            tracing::warn!(domain = %req.domain, error = %e, "路由 SSL 状态持久化失败");
        }
    }

    // 查找已有证书记录
    let existing = certs_dao::get_by_domain(&state.db, &req.domain)
        .await
        .ok()
        .flatten();
    let cert_id = existing.as_ref().map(|e| e.id).unwrap_or(0);

    let cert_entry = CertEntry {
        id: cert_id,
        domain: req.domain.clone(),
        cert_path: req.cert_path,
        key_path: req.key_path,
        expires_at: meta.expires_at,
        issuer: meta.issuer,
        fingerprint: meta.fingerprint,
        auto_renew: existing.as_ref().map(|e| e.auto_renew).unwrap_or(true),
        renew_before_days: existing.as_ref().map(|e| e.renew_before_days).unwrap_or(0),
        created_at: existing.as_ref().and_then(|e| e.created_at.clone()),
        challenge_type: existing
            .as_ref()
            .map(|e| e.challenge_type.clone())
            .unwrap_or_else(|| "http-01".to_string()),
        dns_provider_id: existing.as_ref().and_then(|e| e.dns_provider_id),
        revoked: existing.as_ref().map(|e| e.revoked).unwrap_or(false),
    };
    let cert_id = certs_dao::upsert(&state.db, &cert_entry).await?;

    // 更新路由的 ssl_cert_id
    if let Some(mut entry) = state.shared.routes.get_mut(&req.domain) {
        entry.ssl_cert_id = Some(cert_id);
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = routes_dao::update(&state.db, &req.domain, &updated).await {
            tracing::warn!(domain = %req.domain, error = %e, "路由 ssl_cert_id 持久化失败");
        }
    }

    state
        .audit("cert_upload", &req.domain, "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

pub async fn upload_file(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut domain = None;
    let mut cert_data = None;
    let mut key_data = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| mellona_core::CoreError::BadRequest(format!("文件上传解析失败: {}", e)))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "domain" => {
                domain = Some(field.text().await.map_err(|e| {
                    mellona_core::CoreError::BadRequest(format!("读取域名失败: {}", e))
                })?);
            }
            "cert" => {
                cert_data = Some(field.bytes().await.map_err(|e| {
                    mellona_core::CoreError::BadRequest(format!("读取证书文件失败: {}", e))
                })?);
            }
            "key" => {
                key_data = Some(field.bytes().await.map_err(|e| {
                    mellona_core::CoreError::BadRequest(format!("读取私钥文件失败: {}", e))
                })?);
            }
            _ => {}
        }
    }

    let domain = domain
        .ok_or_else(|| mellona_core::CoreError::BadRequest("缺少 domain 字段".to_string()))?;
    let cert_data = cert_data
        .ok_or_else(|| mellona_core::CoreError::BadRequest("缺少 cert 证书文件".to_string()))?;
    let key_data = key_data
        .ok_or_else(|| mellona_core::CoreError::BadRequest("缺少 key 私钥文件".to_string()))?;

    mellona_core::types::validate_domain(&domain)
        .map_err(mellona_core::CoreError::InvalidDomain)?;

    let cert_dir = format!("/etc/certs/user/{}", domain);
    std::fs::create_dir_all(&cert_dir)
        .map_err(|e| mellona_core::CoreError::Internal(format!("创建证书目录失败: {}", e)))?;

    let cert_path = format!("{}/fullchain.pem", cert_dir);
    let key_path = format!("{}/privkey.pem", cert_dir);

    std::fs::write(&cert_path, &cert_data)
        .map_err(|e| mellona_core::CoreError::Internal(format!("写入证书失败: {}", e)))?;
    std::fs::write(&key_path, &key_data)
        .map_err(|e| mellona_core::CoreError::Internal(format!("写入私钥失败: {}", e)))?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| mellona_core::CoreError::Internal(format!("设置私钥文件权限失败: {}", e)))?;

    let (leaf, chain, key) =
        mellona_core::SharedState::load_cert(&cert_path, &key_path).map_err(|e| {
            let _ = std::fs::remove_dir_all(&cert_dir);
            mellona_core::CoreError::BadRequest(format!("证书加载失败: {}", e))
        })?;

    let meta = mellona_core::SharedState::extract_cert_meta(&leaf)
        .map_err(|e| mellona_core::CoreError::Internal(format!("提取证书元数据失败: {}", e)))?;

    state
        .shared
        .certs
        .insert(domain.clone(), (leaf, chain, key));

    if let Some(mut entry) = state.shared.routes.get_mut(&domain) {
        entry.ssl_enabled = true;
        entry.cert_path = Some(cert_path.clone());
        entry.key_path = Some(key_path.clone());
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = routes_dao::update(&state.db, &domain, &updated).await {
            tracing::warn!(domain = %domain, error = %e, "路由 SSL 状态持久化失败");
        }
    }

    // 查找已有证书记录
    let existing = certs_dao::get_by_domain(&state.db, &domain)
        .await
        .ok()
        .flatten();
    let cert_id = existing.as_ref().map(|e| e.id).unwrap_or(0);

    let cert_entry = CertEntry {
        id: cert_id,
        domain: domain.clone(),
        cert_path,
        key_path,
        expires_at: meta.expires_at,
        issuer: meta.issuer,
        fingerprint: meta.fingerprint,
        auto_renew: existing.as_ref().map(|e| e.auto_renew).unwrap_or(true),
        renew_before_days: existing.as_ref().map(|e| e.renew_before_days).unwrap_or(0),
        created_at: existing.as_ref().and_then(|e| e.created_at.clone()),
        challenge_type: existing
            .as_ref()
            .map(|e| e.challenge_type.clone())
            .unwrap_or_else(|| "http-01".to_string()),
        dns_provider_id: existing.as_ref().and_then(|e| e.dns_provider_id),
        revoked: existing.as_ref().map(|e| e.revoked).unwrap_or(false),
    };
    let cert_id = certs_dao::upsert(&state.db, &cert_entry).await?;

    // 更新路由的 ssl_cert_id
    if let Some(mut entry) = state.shared.routes.get_mut(&domain) {
        entry.ssl_cert_id = Some(cert_id);
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = routes_dao::update(&state.db, &domain, &updated).await {
            tracing::warn!(domain = %domain, error = %e, "路由 ssl_cert_id 持久化失败");
        }
    }

    state
        .audit("cert_upload_file", &domain, "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    delete,
    path = "/api/certs",
    params(DomainQuery),
    responses(
        (status = 200, description = "删除证书成功"),
        (status = 404, description = "证书不存在")
    )
))]
pub async fn delete(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DomainQuery>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = query.domain;
    certs_dao::delete(&state.db, &domain).await?;
    state.shared.certs.remove(&domain);

    if let Some(mut entry) = state.shared.routes.get_mut(&domain) {
        entry.ssl_enabled = false;
        entry.cert_path = None;
        entry.key_path = None;
        entry.ssl_cert_id = None;
        let updated = entry.value().clone();
        drop(entry);
        if let Err(e) = routes_dao::update(&state.db, &domain, &updated).await {
            tracing::warn!(domain = %domain, error = %e, "路由 SSL 状态持久化失败");
        }
    }

    state
        .audit("cert_delete", &domain, "", &ip.to_string())
        .await;

    Ok(Json(json!({"ok": true})))
}

pub async fn update(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
    Json(req): Json<UpdateCertRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut cert = certs_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| mellona_core::CoreError::NotFound(format!("证书记录不存在: {}", id)))?;

    if let Some(v) = req.auto_renew {
        cert.auto_renew = v;
    }
    if let Some(v) = req.renew_before_days {
        // 0 表示跟随全局设置，>0 表示证书自定义天数
        cert.renew_before_days = v;
    }

    certs_dao::upsert(&state.db, &cert).await?;

    state
        .audit(
            "cert_update",
            &cert.domain,
            &format!(
                "auto_renew={} renew_before_days={}",
                cert.auto_renew, cert.renew_before_days
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({"ok": true})))
}

pub async fn download(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let cert = certs_dao::get_by_id(&state.db, id)
        .await?
        .ok_or_else(|| mellona_core::CoreError::NotFound(format!("证书记录不存在: {}", id)))?;

    // 读取证书和私钥文件
    let cert_data = std::fs::read(&cert.cert_path)
        .map_err(|e| mellona_core::CoreError::Internal(format!("读取证书文件失败: {}", e)))?;
    let key_data = std::fs::read(&cert.key_path)
        .map_err(|e| mellona_core::CoreError::Internal(format!("读取私钥文件失败: {}", e)))?;

    // 打包成 ZIP
    let mut buf = Vec::new();
    {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("fullchain.pem", options)
            .map_err(|e| mellona_core::CoreError::Internal(format!("打包证书失败: {}", e)))?;
        zip.write_all(&cert_data)
            .map_err(|e| mellona_core::CoreError::Internal(format!("写入证书失败: {}", e)))?;
        zip.start_file("privkey.pem", options)
            .map_err(|e| mellona_core::CoreError::Internal(format!("打包私钥失败: {}", e)))?;
        zip.write_all(&key_data)
            .map_err(|e| mellona_core::CoreError::Internal(format!("写入私钥失败: {}", e)))?;
        zip.finish()
            .map_err(|e| mellona_core::CoreError::Internal(format!("打包失败: {}", e)))?;
    }

    let filename = format!("{}.zip", cert.domain);
    state
        .audit("cert_download", &cert.domain, "", &ip.to_string())
        .await;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", filename),
        )
        .body(Body::from(buf))
        .map_err(|e| mellona_core::CoreError::Internal(format!("构建响应失败: {}", e)).into())
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct RevokeCertRequest {
    pub id: i64,
}

pub async fn revoke(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<RevokeCertRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cert = certs_dao::get_by_id(&state.db, req.id)
        .await?
        .ok_or_else(|| mellona_core::CoreError::NotFound(format!("证书记录不存在: {}", req.id)))?;

    if cert.revoked {
        return Err(
            mellona_core::CoreError::BadRequest("证书已吊销，无需重复操作".to_string()).into(),
        );
    }

    // 尝试通过 ACME 吊销
    match mellona_acme::revoke_cert(&cert.cert_path, &state.db).await {
        Ok(()) => {
            // 吊销成功：标记为已吊销、关闭自动续签、从内存移除
            let mut updated = cert.clone();
            updated.revoked = true;
            updated.auto_renew = false;
            certs_dao::upsert(&state.db, &updated).await?;

            state.shared.certs.remove(&cert.domain);

            // 关联路由：关闭 SSL 并清除证书引用
            if let Some(mut entry) = state.shared.routes.get_mut(&cert.domain) {
                entry.ssl_enabled = false;
                entry.ssl_cert_id = None;
                entry.cert_path = None;
                entry.key_path = None;
                let route_updated = entry.value().clone();
                drop(entry);
                if let Err(e) = routes_dao::update(&state.db, &cert.domain, &route_updated).await {
                    tracing::warn!(domain = %cert.domain, error = %e, "吊销证书后路由 SSL 状态持久化失败");
                }
            }

            state
                .audit("cert_revoke", &cert.domain, "success", &ip.to_string())
                .await;

            Ok(Json(json!({"ok": true, "message": "证书吊销成功"})))
        }
        Err(e) => {
            state
                .audit(
                    "cert_revoke",
                    &cert.domain,
                    &format!("failed: {}", e),
                    &ip.to_string(),
                )
                .await;
            Err(mellona_core::CoreError::BadRequest(format!("吊销失败: {}", e)).into())
        }
    }
}
