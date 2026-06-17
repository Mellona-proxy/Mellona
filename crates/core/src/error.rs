use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("配置错误: {0}")]
    Config(String),

    #[error("数据库错误: {0}")]
    Database(String),

    #[error("证书加载失败: {path} - {reason}")]
    CertLoad { path: PathBuf, reason: String },

    #[error("TLS 配置失败: {0}")]
    TlsConfig(String),

    #[error("端口绑定失败: {port} - {reason}")]
    BindFailed { port: u16, reason: String },

    #[error("上游地址无效: {0}")]
    InvalidUpstream(String),

    #[error("域名格式错误: {0}")]
    InvalidDomain(String),

    #[error("资源未找到: {0}")]
    NotFound(String),

    #[error("冲突: {0}")]
    Conflict(String),

    #[error("认证失败: {0}")]
    Unauthorized(String),

    #[error("速率限制: {0}")]
    RateLimited(String),

    #[error("参数错误: {0}")]
    BadRequest(String),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("序列化错误: {0}")]
    Serialize(#[from] serde_json::Error),

    #[error("OpenSSL 错误: {0}")]
    Openssl(#[from] openssl::error::ErrorStack),

    #[error("内部错误: {0}")]
    Internal(String),
}
