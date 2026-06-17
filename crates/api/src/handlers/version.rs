use axum::Json;
use serde_json::json;

pub async fn version() -> Json<serde_json::Value> {
    Json(json!({
        "version": mellona_core::VERSION,
        "git_hash": mellona_core::GIT_HASH,
        "build_date": mellona_core::BUILD_DATE,
        "full": mellona_core::version_string()
    }))
}
