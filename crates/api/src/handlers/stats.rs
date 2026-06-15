use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use mellona_core::MetricsSnapshot;
use mellona_core::RouteStatsSnapshot;
use mellona_core::{CircuitBreakerStatus, get_all_breaker_states};
use mellona_db::dao::metrics_dao;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

use crate::state::AppState;

#[derive(Serialize)]
pub struct HistoryPoint {
    pub time: String,
    pub status_2xx: i64,
    pub status_4xx: i64,
    pub status_5xx: i64,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/stats",
    responses(
        (status = 200, description = "获取统计信息")
    )
))]
pub async fn stats(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let total = state.shared.routes.len();
    let active = state.shared.routes.iter().filter(|e| e.enabled).count();
    let tls = state
        .shared
        .routes
        .iter()
        .filter(|e| e.ssl_enabled && e.enabled)
        .count();
    let certs = state.shared.certs.len();
    let streams = state.shared.streams.len();

    Json(json!({
        "total": total,
        "active": active,
        "tls": tls,
        "certs": certs,
        "streams": streams
    }))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/stats/realtime",
    responses(
        (status = 200, description = "获取实时流量指标")
    )
))]
pub async fn realtime(State(state): State<Arc<AppState>>) -> Json<MetricsSnapshot> {
    Json(state.shared.metrics.snapshot())
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/stats/history",
    responses(
        (status = 200, description = "获取过去24小时流量历史")
    )
))]
pub async fn history(State(state): State<Arc<AppState>>) -> Json<Vec<HistoryPoint>> {
    match metrics_dao::list_last_24h(&state.db).await {
        Ok(rows) => {
            let points: Vec<HistoryPoint> = rows
                .into_iter()
                .map(|r| {
                    let time = if r.bucket.len() >= 16 {
                        r.bucket[11..16].to_string()
                    } else {
                        r.bucket
                    };
                    HistoryPoint {
                        time,
                        status_2xx: r.status_2xx,
                        status_4xx: r.status_4xx,
                        status_5xx: r.status_5xx,
                    }
                })
                .collect();
            Json(points)
        }
        Err(_) => Json(vec![]),
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct BreakerResetQuery {
    pub domain: String,
    pub target: String,
}

/// 获取所有后端熔断器状态
pub async fn circuit_breakers(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<CircuitBreakerStatus>> {
    Json(get_all_breaker_states(&state.shared.circuit_breakers))
}

/// 手动重置某个后端目标的熔断器
pub async fn reset_circuit_breaker(
    State(state): State<Arc<AppState>>,
    Query(query): Query<BreakerResetQuery>,
) -> Result<Json<serde_json::Value>, crate::error::ApiError> {
    let key = format!("{}|{}", query.domain, query.target);
    match state.shared.circuit_breakers.get(&key) {
        Some(breaker) => {
            breaker.reset();
            tracing::info!(
                domain = %query.domain,
                target = %query.target,
                "熔断器手动重置"
            );
            Ok(Json(json!({"ok": true})))
        }
        None => Err(mellona_core::CoreError::NotFound(format!(
            "未找到熔断器: domain={}, target={}",
            query.domain, query.target
        ))
        .into()),
    }
}

/// Prometheus /metrics 端点，返回 Prometheus 文本格式指标
pub async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> Response {
    let body = state.prometheus_handle.render();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

/// 获取指定路由的实时统计数据（纯内存，重启清零）
pub async fn route_stats(
    State(state): State<Arc<AppState>>,
    Path(domain): Path<String>,
) -> Json<RouteStatsSnapshot> {
    match state.shared.metrics.get_route_stats(&domain) {
        Some(snapshot) => Json(snapshot),
        None => Json(RouteStatsSnapshot {
            requests: 0,
            errors: 0,
            avg_latency_ms: 0.0,
            error_rate: 0.0,
            bytes_sent: 0,
            bytes_received: 0,
        }),
    }
}
