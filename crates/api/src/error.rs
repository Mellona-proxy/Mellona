use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use mellona_core::CoreError;
use serde_json::json;

pub struct ApiError(pub CoreError);

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self.0 {
            CoreError::NotFound(_) => (StatusCode::NOT_FOUND, 40401, self.0.to_string()),
            CoreError::Conflict(_) => (StatusCode::CONFLICT, 40901, self.0.to_string()),
            CoreError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, 40101, self.0.to_string()),
            CoreError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, 42901, self.0.to_string()),
            CoreError::BadRequest(_) => (StatusCode::BAD_REQUEST, 40001, self.0.to_string()),
            CoreError::InvalidUpstream(_) => (StatusCode::BAD_REQUEST, 40002, self.0.to_string()),
            CoreError::InvalidDomain(_) => (StatusCode::BAD_REQUEST, 40003, self.0.to_string()),
            CoreError::Database(e) => {
                tracing::error!(error = %e, code = 50001, "数据库错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50001,
                    "内部错误".to_string(),
                )
            }
            CoreError::CertLoad { path, reason } => {
                tracing::error!(path = %path.display(), reason = %reason, code = 50002, "证书加载失败");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50002,
                    "内部错误".to_string(),
                )
            }
            CoreError::TlsConfig(e) => {
                tracing::error!(error = %e, code = 50003, "TLS 配置失败");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50003,
                    "内部错误".to_string(),
                )
            }
            CoreError::BindFailed { port, reason } => {
                tracing::error!(port = %port, reason = %reason, code = 50004, "端口绑定失败");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50004,
                    "内部错误".to_string(),
                )
            }
            CoreError::Io(e) => {
                tracing::error!(error = %e, code = 50005, "IO 错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50005,
                    "内部错误".to_string(),
                )
            }
            CoreError::Serialize(e) => {
                tracing::error!(error = %e, code = 50006, "序列化错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50006,
                    "内部错误".to_string(),
                )
            }
            CoreError::Openssl(e) => {
                tracing::error!(error = %e, code = 50007, "OpenSSL 错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50007,
                    "内部错误".to_string(),
                )
            }
            CoreError::Config(e) => {
                tracing::error!(error = %e, code = 50008, "配置错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50008,
                    "内部错误".to_string(),
                )
            }
            CoreError::Internal(e) => {
                tracing::error!(error = %e, code = 50009, "内部错误");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    50009,
                    "内部错误".to_string(),
                )
            }
        };
        (status, Json(json!({ "code": code, "message": message }))).into_response()
    }
}
