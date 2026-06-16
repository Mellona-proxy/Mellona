use axum::Json;
use serde_json::json;

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/health",
    responses(
        (status = 200, description = "服务健康")
    )
))]
pub async fn health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}
