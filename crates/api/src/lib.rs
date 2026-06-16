#![allow(clippy::collapsible_if)]

pub mod error;
pub mod extractors;
pub mod handlers;
pub mod notifications;
pub mod state;

pub use handlers::geoip::start_auto_update_task;
pub use state::AppState;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use mellona_core::CoreError;
use mellona_db::dao::settings_dao;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::handlers::{
    access_rules, acme, audit, auth, avatar, basic_auth_rules, certs, ddns, dns_providers, export,
    geoip, health, location_acl_rules, location_rules, notifications as notification_handlers,
    rate_limit_rules, route_acl_rules, routes, rule_groups, settings, stats, streams, system,
    version,
};

#[cfg(feature = "swagger")]
use utoipa::OpenApi;
#[cfg(feature = "swagger")]
use utoipa_swagger_ui::SwaggerUi;

#[cfg(feature = "swagger")]
#[derive(OpenApi)]
#[openapi(
    paths(
        health::health,
        auth::login,
        auth::change_password,
        routes::list,
        routes::create,
        routes::update,
        routes::delete,
        streams::list,
        streams::create,
        streams::update,
        streams::delete,
        certs::list,
        certs::upload,
        certs::update,
        certs::delete,
        acme::issue,
        acme::status,
        acme::create_token,
        acme::delete_token,
        settings::get_settings,
        settings::update_settings,
        stats::stats,
        export::export,
        export::import,
        system::reload,
        audit::list,
        audit::cleanup,
    ),
    components(
        schemas(
            mellona_core::types::RouteEntry,
            mellona_core::types::StreamEntry,
            mellona_core::types::CertEntry,
            auth::LoginRequest,
            auth::ChangePasswordRequest,
            acme::IssueCertRequest,
            acme::AcmeTokenRequest,
            certs::UploadCertRequest,
            certs::UpdateCertRequest,
            routes::UpdateRouteRequest,
            settings::UpdateSettingsRequest,
            export::ExportData,
            export::ImportRequest,
            audit::AuditCleanupRequest,
            mellona_core::types::AuditLogEntry,
        )
    ),
    tags(
        (name = "auth", description = "认证管理"),
        (name = "routes", description = "路由规则管理"),
        (name = "streams", description = "四层转发管理"),
        (name = "certs", description = "证书管理"),
        (name = "acme", description = "ACME 证书签发"),
        (name = "settings", description = "系统设置"),
        (name = "system", description = "系统操作"),
        (name = "audit", description = "审计日志"),
    )
)]
struct ApiDoc;

const PUBLIC_PATHS: &[&str] = &["/api/health", "/api/auth/login", "/metrics"];

async fn jwt_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();

    let is_public = PUBLIC_PATHS.contains(&path)
        || path.starts_with("/swagger-ui")
        || path.starts_with("/api-docs");

    if is_public {
        return next.run(req).await;
    }

    let auth_header = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match auth_header {
        Some(token) => {
            let secret = match settings_dao::get_jwt_secret(&state.db).await {
                Ok(s) => s,
                Err(_) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "内部错误").into_response();
                }
            };

            if auth::verify_token(
                token,
                &secret,
                state
                    .shared
                    .token_version
                    .load(std::sync::atomic::Ordering::Relaxed),
            ) {
                next.run(req).await
            } else {
                (StatusCode::UNAUTHORIZED, "{\"error\":\"unauthorized\"}").into_response()
            }
        }
        None => (StatusCode::UNAUTHORIZED, "{\"error\":\"unauthorized\"}").into_response(),
    }
}

fn build_cors_layer(state: &Arc<AppState>) -> CorsLayer {
    let default_origins = vec![
        "http://localhost:5173".to_string(),
        "http://localhost:3000".to_string(),
    ];

    let env_origins = std::env::var("CORS_ORIGINS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|o| o.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let setting_origins = state
        .shared
        .get_setting("cors_origins")
        .map(|s| {
            s.split(',')
                .map(|o| o.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let origins: Vec<String> = if !env_origins.is_empty() {
        env_origins
    } else if !setting_origins.is_empty() {
        setting_origins
    } else {
        default_origins
    };

    let parsed: Vec<_> = origins.iter().filter_map(|o| o.parse().ok()).collect();

    if parsed.is_empty() {
        tracing::debug!("CORS: 无有效源，使用默认值");
        return CorsLayer::new()
            .allow_origin([
                "http://localhost:5173".parse().unwrap(),
                "http://localhost:3000".parse().unwrap(),
            ])
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::PUT,
                axum::http::Method::DELETE,
            ])
            .allow_headers([
                axum::http::header::CONTENT_TYPE,
                axum::http::header::AUTHORIZATION,
            ]);
    }

    tracing::debug!("CORS 允许源: {:?}", origins);

    CorsLayer::new()
        .allow_origin(parsed)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
        ])
}

pub fn create_router(state: Arc<AppState>) -> Router {
    let cors = build_cors_layer(&state);

    let public_routes = Router::new()
        .route("/api/health", get(health::health))
        .route("/api/auth/login", post(auth::login))
        .route("/api/avatar", get(avatar::get_avatar))
        .route("/metrics", get(stats::prometheus_metrics));

    let protected_routes = Router::new()
        .route("/api/version", get(version::version))
        .route("/api/auth/change-password", post(auth::change_password))
        .route("/api/avatar", post(avatar::refresh_avatar))
        .route(
            "/api/routes",
            get(routes::list)
                .post(routes::create)
                .put(routes::update)
                .delete(routes::delete),
        )
        .route(
            "/api/routes/{domain}/canary/start",
            post(routes::canary_start),
        )
        .route(
            "/api/routes/{domain}/canary/stop",
            post(routes::canary_stop),
        )
        .route(
            "/api/routes/{domain}/canary/rollback",
            post(routes::canary_rollback),
        )
        .route(
            "/api/routes/{domain}/canary/status",
            get(routes::canary_status),
        )
        .route("/api/routes/declare", post(routes::declare_routes))
        .route("/api/routes/{domain}/stats", get(stats::route_stats))
        .route("/api/streams", get(streams::list).post(streams::create))
        .route(
            "/api/streams/{name}",
            put(streams::update).delete(streams::delete),
        )
        .route("/api/certs", get(certs::list).delete(certs::delete))
        .route("/api/certs/{id}", put(certs::update).get(certs::download))
        .route("/api/certs/upload", post(certs::upload))
        .route("/api/certs/upload-file", post(certs::upload_file))
        .route("/api/certs/issue", post(acme::issue))
        .route("/api/certs/issue-dns", post(acme::issue_dns))
        .route("/api/certs/revoke", post(certs::revoke))
        .route("/api/certs/status", get(acme::status))
        .route("/api/acme/token", post(acme::create_token))
        .route("/api/acme/token/{token}", delete(acme::delete_token))
        .route(
            "/api/settings",
            get(settings::get_settings).put(settings::update_settings),
        )
        .route("/api/stats", get(stats::stats))
        .route("/api/stats/realtime", get(stats::realtime))
        .route("/api/stats/history", get(stats::history))
        .route("/api/stats/circuit-breakers", get(stats::circuit_breakers))
        .route(
            "/api/stats/circuit-breakers/reset",
            post(stats::reset_circuit_breaker),
        )
        .route("/api/export", get(export::export))
        .route("/api/export/declarative", get(export::export_declarative))
        .route("/api/import", post(export::import))
        .route("/api/system/reload", post(system::reload))
        .route("/api/audit", get(audit::list))
        .route("/api/audit/cleanup", post(audit::cleanup))
        .route(
            "/api/access-rules",
            get(access_rules::list).post(access_rules::create),
        )
        .route(
            "/api/access-rules/{id}",
            put(access_rules::update).delete(access_rules::delete),
        )
        .route(
            "/api/basic-auth",
            get(basic_auth_rules::list).post(basic_auth_rules::create),
        )
        .route(
            "/api/basic-auth/{id}",
            put(basic_auth_rules::update).delete(basic_auth_rules::delete),
        )
        .route(
            "/api/rate-limits",
            get(rate_limit_rules::list).post(rate_limit_rules::create),
        )
        .route(
            "/api/rate-limits/{id}",
            put(rate_limit_rules::update).delete(rate_limit_rules::delete),
        )
        .route(
            "/api/rule-groups",
            get(rule_groups::list_groups).post(rule_groups::create_group),
        )
        .route(
            "/api/rule-groups/{id}",
            get(rule_groups::get_group)
                .put(rule_groups::update_group)
                .delete(rule_groups::delete_group),
        )
        .route(
            "/api/route-rule-groups",
            get(rule_groups::list_route_groups).post(rule_groups::bind_route_groups),
        )
        .route("/api/route-acl-rules", get(route_acl_rules::list))
        .route(
            "/api/route-acl-rules/{domain}",
            post(route_acl_rules::bind).put(route_acl_rules::set_rules),
        )
        .route(
            "/api/route-acl-rules/bind/{id}",
            delete(route_acl_rules::unbind),
        )
        .route(
            "/api/location-rules",
            get(location_rules::list).post(location_rules::create),
        )
        .route(
            "/api/location-rules/{id}",
            put(location_rules::update).delete(location_rules::delete),
        )
        .route(
            "/api/location-acl-rules",
            get(location_acl_rules::list)
                .post(location_acl_rules::bind)
                .put(location_acl_rules::replace),
        )
        .route(
            "/api/location-acl-rules/{id}",
            delete(location_acl_rules::unbind),
        )
        .route(
            "/api/location-rule-groups",
            get(location_acl_rules::list_groups).post(location_acl_rules::set_groups),
        )
        .route(
            "/api/geoip/upload",
            post(geoip::upload_mmdb).layer(axum::extract::DefaultBodyLimit::max(50 * 1024 * 1024)),
        )
        .route("/api/geoip/status", get(geoip::status))
        .route("/api/geoip/countries", get(geoip::list_countries))
        .route("/api/geoip/import", post(geoip::import_country))
        .route("/api/geoip/rules", get(geoip::list_geoip_rules))
        .route("/api/geoip/rules/{id}", delete(geoip::delete_geoip_rule))
        .route(
            "/api/geoip/license-key",
            get(geoip::get_license_key_status).post(geoip::save_license_key),
        )
        .route("/api/geoip/download", post(geoip::download_from_api))
        .route(
            "/api/dns-providers",
            get(dns_providers::list).post(dns_providers::create),
        )
        .route(
            "/api/dns-providers/types",
            get(dns_providers::list_provider_types),
        )
        .route(
            "/api/dns-providers/{id}",
            get(dns_providers::get)
                .put(dns_providers::update)
                .delete(dns_providers::delete),
        )
        .route("/api/ddns", get(ddns::list).post(ddns::create))
        .route("/api/ddns/detect-ip", get(ddns::detect_ip))
        .route(
            "/api/ddns/{id}",
            get(ddns::get).put(ddns::update).delete(ddns::delete),
        )
        .route("/api/ddns/{id}/trigger", post(ddns::trigger))
        .route(
            "/api/notification/channels",
            get(notification_handlers::list_channels).post(notification_handlers::create_channel),
        )
        .route(
            "/api/notification/channels/{id}",
            put(notification_handlers::update_channel)
                .delete(notification_handlers::delete_channel),
        )
        .route(
            "/api/notification/channels/{id}/test",
            post(notification_handlers::test_channel),
        )
        .route(
            "/api/notification/rules",
            get(notification_handlers::list_rules).post(notification_handlers::create_rule),
        )
        .route(
            "/api/notification/rules/{id}",
            put(notification_handlers::update_rule).delete(notification_handlers::delete_rule),
        )
        .route(
            "/api/notification/event-types",
            get(notification_handlers::list_event_types),
        )
        .route(
            "/api/notification/history",
            get(notification_handlers::list_history),
        )
        .route(
            "/api/notification/dead/{id}/retry",
            post(notification_handlers::retry_dead),
        )
        .route(
            "/api/notification/dead/{id}",
            delete(notification_handlers::delete_dead),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            jwt_auth_middleware,
        ));

    let dist_dir = std::env::var("MELLONA_DIST_DIR").unwrap_or_else(|_| "/app/dist".to_string());

    let router = Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .fallback_service(
            ServeDir::new(&dist_dir).fallback(ServeFile::new(format!("{}/index.html", dist_dir))),
        )
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state);

    #[cfg(feature = "swagger")]
    let router = router
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()));

    router
}

pub async fn start_server(state: Arc<AppState>, addr: String) -> Result<(), CoreError> {
    if let Err(e) = mellona_db::dao::settings_dao::ensure_jwt_secret(&state.db).await {
        tracing::warn!(error = %e, "JWT secret 初始化失败");
    }

    let app = create_router(state.clone());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(CoreError::Io)?;

    let shutdown = state.shared.shutdown.clone();

    tracing::debug!("API 服务器启动: {}", addr);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown.cancelled().await })
    .await
    .map_err(|e| CoreError::Internal(e.to_string()))?;

    Ok(())
}

pub fn start_metrics_flush_task(
    db: mellona_db::SqlitePool,
    metrics: Arc<mellona_core::ProxyMetrics>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    flush_metrics(&db, &metrics).await;
                    tracing::debug!("指标刷写任务退出");
                    break;
                }
                _ = interval.tick() => {
                    flush_metrics(&db, &metrics).await;
                }
            }
        }
    });
}

async fn flush_metrics(db: &mellona_db::SqlitePool, metrics: &mellona_core::ProxyMetrics) {
    let (status_2xx, status_4xx, status_5xx) = metrics.snapshot_and_reset_status();
    if status_2xx == 0 && status_4xx == 0 && status_5xx == 0 {
        return;
    }

    let now = chrono::Utc::now();
    let bucket = now.format("%Y-%m-%d %H:00").to_string();

    match mellona_db::dao::metrics_dao::upsert(
        db,
        &bucket,
        status_2xx as i64,
        status_4xx as i64,
        status_5xx as i64,
    )
    .await
    {
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "指标写入失败"),
    }

    if let Err(e) = mellona_db::dao::metrics_dao::cleanup_old(db).await {
        tracing::debug!(error = %e, "旧指标清理失败");
    }
}
