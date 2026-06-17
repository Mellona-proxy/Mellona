use axum::Json;
use axum::extract::State;
use mellona_core::SharedState;
use mellona_db::dao;
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/system/reload",
    responses(
        (status = 200, description = "状态重载结果")
    )
))]
pub async fn reload(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut routes_loaded = 0u64;
    let mut streams_loaded = 0u64;
    let mut certs_loaded = 0u64;
    let mut cert_errors: Vec<serde_json::Value> = Vec::new();

    let routes = dao::routes_dao::list_all(&state.db).await?;
    state.shared.routes.clear();
    let domains: Vec<String> = routes.iter().map(|r| r.domain.clone()).collect();
    for r in routes {
        state.shared.routes.insert(r.domain.clone(), r);
        routes_loaded += 1;
    }

    // 重新加载所有域名的 Location ACL 和 SNI 级 ACL（数据库不存储 acl_overrides，需内存重建）
    for domain in &domains {
        state.reload_location_rules(domain).await;
        state.rebuild_domain_acl_rules(domain).await;
    }

    let streams = dao::streams_dao::list_all(&state.db).await?;
    let old_stream_names: Vec<String> = state
        .shared
        .streams
        .iter()
        .map(|s| s.key().clone())
        .collect();
    for name in &old_stream_names {
        state.stream_manager.stop_stream(name).await;
    }
    state.shared.streams.clear();
    for s in streams {
        let name = s.name.clone();
        state.shared.streams.insert(name.clone(), s.clone());
        if s.enabled {
            state.stream_manager.spawn_stream_task(s);
        }
        streams_loaded += 1;
    }

    let certs = dao::certs_dao::list_all(&state.db).await?;
    state.shared.certs.clear();
    for c in &certs {
        match SharedState::load_cert(&c.cert_path, &c.key_path) {
            Ok(parsed) => {
                state.shared.certs.insert(c.domain.clone(), parsed);
                certs_loaded += 1;
            }
            Err(e) => {
                tracing::error!(domain = %c.domain, error = %e, "证书加载失败");
                cert_errors.push(json!({
                    "domain": c.domain,
                    "error": e.to_string()
                }));
            }
        }
    }

    let status = if cert_errors.is_empty() {
        "success"
    } else if certs_loaded > 0 || routes_loaded > 0 || streams_loaded > 0 {
        "partial_success"
    } else {
        "failed"
    };

    tracing::info!(
        routes = routes_loaded,
        streams = streams_loaded,
        certs = certs_loaded,
        cert_errors = cert_errors.len(),
        "状态重载完成"
    );

    state
        .audit(
            "system_reload",
            "system",
            &format!(
                "routes:{} streams:{} certs:{}",
                routes_loaded, streams_loaded, certs_loaded
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({
        "status": status,
        "routes_loaded": routes_loaded,
        "streams_loaded": streams_loaded,
        "certs_loaded": certs_loaded,
        "cert_errors": cert_errors
    })))
}
