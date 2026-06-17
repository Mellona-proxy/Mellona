use openssl::pkey::PKey;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

use crate::rule_group::RouteAclRule;

fn default_true() -> bool {
    true
}

fn default_cb_window() -> u32 {
    30
}

fn default_cb_failure_percent() -> u32 {
    50
}

fn default_cb_min_requests() -> u32 {
    5
}

fn default_cb_recovery_secs() -> u64 {
    30
}

fn default_slow_start_secs() -> u64 {
    30
}
fn default_slow_start_start_percent() -> u32 {
    10
}
fn default_slow_start_failure_percent() -> u32 {
    50
}
fn default_slow_start_min_probes() -> u32 {
    3
}
fn default_canary_start_percent() -> u32 {
    5
}
fn default_canary_end_percent() -> u32 {
    100
}
fn default_canary_duration_secs() -> u64 {
    600
}
fn default_canary_status() -> String {
    "idle".to_string()
}
fn default_canary_error_threshold() -> u32 {
    5
}
fn default_canary_min_requests() -> u32 {
    3
}
fn default_source() -> String {
    "manual".to_string()
}

fn default_renew_before_days() -> u32 {
    0
}
fn default_challenge_type() -> String {
    "http-01".to_string()
}
use std::time::Instant;

pub type RouteTable = Arc<dashmap::DashMap<String, RouteEntry>>;
pub type CertTable = Arc<dashmap::DashMap<String, (X509, Vec<X509>, PKey<openssl::pkey::Private>)>>;
pub type AcmeTokenTable = Arc<dashmap::DashMap<String, String>>;
pub type StreamTable = Arc<dashmap::DashMap<String, StreamEntry>>;
pub type StreamHandle = (
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
);
pub type StreamHandles = Arc<dashmap::DashMap<String, StreamHandle>>;
pub type LoginAttempts = Arc<dashmap::DashMap<IpAddr, (u32, Instant)>>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub enum IssueStatus {
    Pending,
    Success,
    Failed(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct RouteEntry {
    #[cfg_attr(feature = "swagger", schema(example = "app.example.com"))]
    pub domain: String,
    #[cfg_attr(feature = "swagger", schema(example = "proxy"))]
    pub route_type: String,
    #[cfg_attr(feature = "swagger", schema(example = "http://10.0.0.5:8080"))]
    pub upstream: String,
    #[cfg_attr(feature = "swagger", schema(example = "https"))]
    pub forward_scheme: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "new.example.com"))]
    pub forward_domain: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = 301))]
    pub redirect_status_code: u16,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub preserve_path: bool,
    #[cfg_attr(feature = "swagger", schema(example = "<h1>Not Found</h1>"))]
    pub custom_content: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "inline"))]
    pub custom_content_type: String,
    /// 自定义页面 HTTP 状态码（默认 200，支持 200/404/503 等）
    #[serde(default = "default_custom_status_code")]
    #[cfg_attr(feature = "swagger", schema(example = 200))]
    pub custom_status_code: u16,
    #[cfg_attr(feature = "swagger", schema(example = "{\"X-Custom\":[\"value\"]}"))]
    pub custom_headers: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "^/old/(.*)$"))]
    pub url_rewrite_pattern: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "/new/$1"))]
    pub url_rewrite_replacement: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "X-Feature-Flag"))]
    pub conditional_header_name: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = "enabled"))]
    pub conditional_header_value: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub ssl_enabled: bool,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub force_https: bool,
    #[cfg_attr(feature = "swagger", schema(example = false))]
    pub hsts: bool,
    #[cfg_attr(feature = "swagger", schema(example = false))]
    pub hsts_subdomains: bool,
    #[cfg_attr(feature = "swagger", schema(example = false))]
    pub hsts_preload: bool,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub cache_assets: bool,
    /// 服务端缓存 TTL（秒），0 表示使用默认 86400
    #[serde(default)]
    #[cfg_attr(feature = "swagger", schema(example = 86400))]
    pub cache_ttl_seconds: u32,
    /// 服务端缓存路径前缀（空表示缓存所有静态资源）
    #[serde(default)]
    #[cfg_attr(feature = "swagger", schema(example = ["/static/", "/assets/"]))]
    pub cache_path_prefixes: Vec<String>,
    #[cfg_attr(feature = "swagger", schema(example = "1.1"))]
    pub min_http_version: String,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    /// 关联的证书记录 ID（certs 表），支持通配符证书共享
    #[serde(default)]
    pub ssl_cert_id: Option<i64>,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub ssl_verify: bool,
    #[serde(default = "default_true")]
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub enable_x_content_type_options: bool,
    #[serde(default = "default_true")]
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub enable_x_frame_options: bool,
    #[serde(default = "default_true")]
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub enable_referrer_policy: bool,
    #[serde(default)]
    #[cfg_attr(feature = "swagger", schema(example = "random"))]
    pub lb_policy: String,
    #[serde(default)]
    #[cfg_attr(feature = "swagger", schema(example = "3,1"))]
    pub lb_weights: String,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub enabled: bool,
    /// 健康状态变化时的 Webhook 通知 URL（可选）
    #[serde(default)]
    #[cfg_attr(
        feature = "swagger",
        schema(example = "https://backend.example.com/health-webhook")
    )]
    pub health_webhook_url: Option<String>,
    /// 是否启用熔断器（默认 true，单后端场景建议关闭）
    #[serde(default = "default_true")]
    pub circuit_breaker_enabled: bool,
    /// 滑动窗口大小（秒，默认 30）
    #[serde(default = "default_cb_window")]
    pub cb_window_secs: u32,
    /// 窗口内失败率阈值（0-100，默认 50，即失败率 ≥50% 触发熔断）
    #[serde(default = "default_cb_failure_percent")]
    pub cb_failure_percent: u32,
    /// 窗口内最少请求数，低于此数不评估成功率（默认 5）
    #[serde(default = "default_cb_min_requests")]
    pub cb_min_requests: u32,
    /// 熔断持续时间（秒，默认 30），之后进入慢启动
    #[serde(default = "default_cb_recovery_secs")]
    pub cb_recovery_secs: u64,
    /// 慢启动持续时间（秒，默认 30），期间流量从 slow_start_start_percent 线性增长到 100%
    #[serde(default = "default_slow_start_secs")]
    pub slow_start_secs: u64,
    /// 慢启动起始流量比例（0-100，默认 10 即 10%）
    #[serde(default = "default_slow_start_start_percent")]
    pub slow_start_start_percent: u32,
    /// 慢启动（半开）失败率阈值（0-100，默认 50，即探测失败率 ≥50% 才回退 Open）
    #[serde(default = "default_slow_start_failure_percent")]
    pub slow_start_failure_percent: u32,
    /// 慢启动（半开）最少探测请求数（默认 3，低于此数不评估失败率）
    #[serde(default = "default_slow_start_min_probes")]
    pub slow_start_min_probes: u32,
    /// 上游连接/读写超时（秒，0 表示使用 Pingora 默认值约 60s）
    #[serde(default)]
    pub upstream_timeout_secs: u32,
    /// 是否启用多后端模式（默认 false，单后端直连跳过 LB 逻辑）
    #[serde(default)]
    pub multi_backend: bool,
    /// 是否启用 gRPC 代理模式（默认 false，启用后强制 HTTP/2 上游、跳过缓存、更长超时）
    #[serde(default)]
    pub grpc_enabled: bool,
    /// 金丝雀发布：是否启用（默认 false）
    #[serde(default)]
    pub canary_enabled: bool,
    /// 金丝雀发布：目标后端索引（0-based，对应 upstream 中的第几个后端）
    #[serde(default)]
    pub canary_target_index: u32,
    /// 金丝雀发布：起始权重百分比（0-100，默认 5）
    #[serde(default = "default_canary_start_percent")]
    pub canary_start_percent: u32,
    /// 金丝雀发布：目标权重百分比（0-100，默认 100）
    #[serde(default = "default_canary_end_percent")]
    pub canary_end_percent: u32,
    /// 金丝雀发布：渐进持续时间（秒，默认 600 = 10分钟）
    #[serde(default = "default_canary_duration_secs")]
    pub canary_duration_secs: u64,
    /// 金丝雀发布：当前状态（idle/running/completed/rolled_back）
    #[serde(default = "default_canary_status")]
    pub canary_status: String,
    /// 金丝雀发布：错误率阈值百分比（0-100，默认 5，即 5% 错误率触发回滚）
    #[serde(default = "default_canary_error_threshold")]
    pub canary_error_threshold_percent: u32,
    /// 金丝雀发布：最少请求数（低于此数不评估错误率，默认 3）
    #[serde(default = "default_canary_min_requests")]
    pub canary_min_requests: u32,
    /// 路由来源：manual（手动创建）、docker（自动发现）、declarative（声明式配置）
    #[serde(default = "default_source")]
    pub source: String,
    /// Docker 容器 ID（仅 source=docker 时有值，容器停止时用于匹配删除）
    #[serde(default)]
    pub docker_container_id: Option<String>,
    /// 路径级高级路由规则（从 location_rules 表加载，不存 routes 表）
    #[serde(default)]
    pub locations: Vec<LocationRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct StreamEntry {
    #[cfg_attr(feature = "swagger", schema(example = "mysql-forward"))]
    pub name: String,
    #[cfg_attr(feature = "swagger", schema(example = 3307))]
    pub listen_port: u16,
    #[cfg_attr(feature = "swagger", schema(example = "10.0.0.3"))]
    pub target_addr: String,
    #[cfg_attr(feature = "swagger", schema(example = 3306))]
    pub target_port: u16,
    #[cfg_attr(feature = "swagger", schema(example = "tcp"))]
    pub protocol: String,
    #[cfg_attr(feature = "swagger", schema(example = false))]
    pub tls_enabled: bool,
    #[cfg_attr(feature = "swagger", schema(example = "termination"))]
    pub tls_mode: String,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    #[cfg_attr(feature = "swagger", schema(example = true))]
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct CertEntry {
    /// 证书 ID（数据库自增主键）
    #[serde(default)]
    pub id: i64,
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
    /// 到期时间（ISO 8601 格式）
    pub expires_at: Option<String>,
    /// 证书颁发者（如 "Let's Encrypt Authority X3"）
    #[serde(default)]
    pub issuer: Option<String>,
    /// 证书 SHA-256 指纹
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// 是否自动续签
    #[serde(default = "default_true")]
    pub auto_renew: bool,
    /// 续签提前天数（默认 30 天）
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
    /// 签发时间（ISO 8601 格式）
    #[serde(default)]
    pub created_at: Option<String>,
    /// 签发验证方式：http-01 或 dns-01
    #[serde(default = "default_challenge_type")]
    pub challenge_type: String,
    /// DNS Provider ID（仅 dns-01 签发时有值，用于自动续签）
    #[serde(default)]
    pub dns_provider_id: Option<i64>,
    /// 是否已吊销
    #[serde(default)]
    pub revoked: bool,
}

/// 证书元数据（从 X509 证书中提取）
#[derive(Clone, Debug)]
pub struct CertMeta {
    pub expires_at: Option<String>,
    pub issuer: Option<String>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::IntoParams))]
pub struct ListParams {
    pub page: Option<u64>,
    pub page_size: Option<u64>,
    pub keyword: Option<String>,
    pub route_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct PagedResponse<T: Serialize> {
    pub total: u64,
    pub page: u64,
    pub page_size: u64,
    pub items: Vec<T>,
}

impl ListParams {
    pub fn page(&self) -> u64 {
        self.page.unwrap_or(1).max(1)
    }

    pub fn page_size(&self) -> u64 {
        self.page_size.unwrap_or(20).clamp(1, 100)
    }

    pub fn keyword(&self) -> Option<&str> {
        self.keyword.as_deref().filter(|k| !k.is_empty())
    }

    pub fn route_type(&self) -> Option<&str> {
        self.route_type.as_deref().filter(|t| !t.is_empty())
    }
}

impl<T: Serialize> PagedResponse<T> {
    pub fn new(all: Vec<T>, params: &ListParams) -> Self {
        let page = params.page();
        let page_size = params.page_size();
        let total = all.len() as u64;
        let skip = ((page - 1) * page_size) as usize;
        let items: Vec<T> = all
            .into_iter()
            .skip(skip)
            .take(page_size as usize)
            .collect();
        Self {
            total,
            page,
            page_size,
            items,
        }
    }

    pub fn new_filtered<F>(all: Vec<T>, params: &ListParams, filter: F) -> Self
    where
        F: Fn(&T) -> bool,
    {
        let filtered: Vec<T> = all.into_iter().filter(filter).collect();
        Self::new(filtered, params)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    pub ver: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AuditLogEntry {
    #[cfg_attr(feature = "swagger", schema(example = 1))]
    pub id: i64,
    #[cfg_attr(feature = "swagger", schema(example = "route_create"))]
    pub action: String,
    #[cfg_attr(feature = "swagger", schema(example = "app.example.com"))]
    pub target: String,
    #[cfg_attr(feature = "swagger", schema(example = "{\"route_type\":\"proxy\"}"))]
    pub detail: String,
    #[cfg_attr(feature = "swagger", schema(example = "192.168.1.1"))]
    pub ip: String,
    #[cfg_attr(feature = "swagger", schema(example = "2026-01-01 00:00:00"))]
    pub created_at: String,
}

pub fn validate_upstream(upstream: &str) -> Result<(), String> {
    // 支持逗号分隔的多目标负载均衡
    let targets: Vec<&str> = upstream
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    if targets.is_empty() {
        return Err("upstream 地址不能为空".to_string());
    }

    for target in &targets {
        let addr = if let Some(a) = target.strip_prefix("https://") {
            a.trim_end_matches('/')
        } else if let Some(a) = target.strip_prefix("http://") {
            a.trim_end_matches('/')
        } else {
            return Err(format!(
                "upstream 目标 {} 必须以 http:// 或 https:// 开头",
                target
            ));
        };
        if addr.is_empty() {
            return Err("upstream 地址不能为空".to_string());
        }
        let host = addr.split(':').next().unwrap_or("");
        if host.is_empty() {
            return Err("upstream 主机名不能为空".to_string());
        }
        if !addr.contains(':') {
            return Err(format!("upstream 目标 {} 必须包含端口号", target));
        }
        let port_str = addr.rsplit(':').next().unwrap_or("");
        if port_str.parse::<u16>().is_err() {
            return Err(format!("upstream 目标 {} 端口号无效: {}", target, port_str));
        }
    }
    Ok(())
}

/// 验证域名标签（共用逻辑）
fn validate_domain_labels(labels: &[&str]) -> Result<(), String> {
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err("域名标签长度必须在1-63之间".to_string());
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("域名标签只能包含字母、数字和连字符".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("域名标签不能以连字符开头或结尾".to_string());
        }
    }
    let tld = labels.last().unwrap();
    if !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err("顶级域名只能包含字母".to_string());
    }
    Ok(())
}

pub fn validate_target_addr(addr: &str) -> Result<(), String> {
    if addr.is_empty() {
        return Err("目标地址不能为空".to_string());
    }
    if addr.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let labels: Vec<&str> = addr.split('.').collect();
    if labels.len() < 2 {
        return Err("目标地址必须是合法的 IPv4、IPv6 或域名".to_string());
    }
    validate_domain_labels(&labels)
        .map_err(|_| "目标地址必须是合法的 IPv4、IPv6 或域名".to_string())?;
    Ok(())
}

pub fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("域名不能为空".to_string());
    }
    if domain.contains('/')
        || domain.contains('\\')
        || domain.contains('\0')
        || domain.contains('\r')
        || domain.contains('\n')
    {
        return Err("域名包含非法字符".to_string());
    }
    if domain.len() > 253 {
        return Err("域名长度不能超过253个字符".to_string());
    }
    // 支持泛域名: *.example.com
    let check_domain = if domain.starts_with("*.") {
        &domain[2..]
    } else {
        domain
    };
    let labels: Vec<&str> = check_domain.split('.').collect();
    if labels.len() < 2 {
        return Err("域名格式错误".to_string());
    }
    validate_domain_labels(&labels).map_err(|_| "域名格式错误".to_string())?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::IntoParams))]
pub struct DomainQuery {
    pub domain: String,
}

// ==================== 通知模块 ====================

/// 通知渠道类型
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum NotificationChannelType {
    Email,
    Webhook,
}

/// 通知渠道配置
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct NotificationChannel {
    pub id: i64,
    pub name: String,
    pub channel_type: NotificationChannelType,
    /// Email: SMTP 配置 JSON; Webhook: URL + 可选 Secret JSON
    pub config: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// 通知事件类型（与审计日志 action 对应）
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub enum NotificationEventType {
    // 证书
    CertExpiring,
    CertExpired,
    CertIssue,
    CertRenew,
    CertCleanup,
    // 路由
    RouteCreate,
    RouteUpdate,
    RouteDelete,
    RouteDeclare,
    RouteAclBind,
    RouteAclUnbind,
    RouteAclSet,
    // DDNS
    DdnsUpdate,
    DdnsIpChange,
    DdnsTaskCreate,
    DdnsTaskUpdate,
    DdnsTaskDelete,
    DdnsTaskTrigger,
    // 认证
    LoginSuccess,
    LoginFailure,
    // 熔断/金丝雀
    CircuitBreaker,
    CanaryRollback,
    CanaryStart,
    CanaryStop,
    CanaryCompleted,
}

impl NotificationEventType {
    pub fn action(&self) -> &str {
        match self {
            Self::CertExpiring => "cert_expiring",
            Self::CertExpired => "cert_expired",
            Self::CertIssue => "cert_issue",
            Self::CertRenew => "cert_renew",
            Self::CertCleanup => "cert_cleanup",
            Self::RouteCreate => "route_create",
            Self::RouteUpdate => "route_update",
            Self::RouteDelete => "route_delete",
            Self::RouteDeclare => "route_declare",
            Self::RouteAclBind => "route_acl_bind",
            Self::RouteAclUnbind => "route_acl_unbind",
            Self::RouteAclSet => "route_acl_set",
            Self::DdnsUpdate => "ddns_update",
            Self::DdnsIpChange => "ddns_ip_change",
            Self::DdnsTaskCreate => "ddns_task_create",
            Self::DdnsTaskUpdate => "ddns_task_update",
            Self::DdnsTaskDelete => "ddns_task_delete",
            Self::DdnsTaskTrigger => "ddns_task_trigger",
            Self::LoginSuccess => "login_success",
            Self::LoginFailure => "login_failure",
            Self::CircuitBreaker => "circuit_breaker",
            Self::CanaryRollback => "canary_rollback",
            Self::CanaryStart => "canary_start",
            Self::CanaryStop => "canary_stop",
            Self::CanaryCompleted => "canary_completed",
        }
    }

    pub fn all() -> Vec<Self> {
        vec![
            Self::CertExpiring,
            Self::CertExpired,
            Self::CertIssue,
            Self::CertRenew,
            Self::CertCleanup,
            Self::RouteCreate,
            Self::RouteUpdate,
            Self::RouteDelete,
            Self::RouteDeclare,
            Self::RouteAclBind,
            Self::RouteAclUnbind,
            Self::RouteAclSet,
            Self::DdnsUpdate,
            Self::DdnsIpChange,
            Self::DdnsTaskCreate,
            Self::DdnsTaskUpdate,
            Self::DdnsTaskDelete,
            Self::DdnsTaskTrigger,
            Self::LoginSuccess,
            Self::LoginFailure,
            Self::CircuitBreaker,
            Self::CanaryRollback,
            Self::CanaryStart,
            Self::CanaryStop,
            Self::CanaryCompleted,
        ]
    }
}

/// 通知规则：事件 → 渠道绑定
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct NotificationRule {
    pub id: i64,
    pub name: String,
    pub event_type: String,
    pub channel_id: i64,
    pub enabled: bool,
    /// 防抖间隔（秒），0 表示不防抖
    pub debounce_secs: u64,
    pub created_at: String,
}

/// 邮件渠道配置
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct EmailConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    pub smtp_password: String,
    pub smtp_tls: bool,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
}

/// Webhook 渠道配置
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct WebhookConfig {
    pub url: String,
    pub secret: Option<String>,
}

// ==================== 路径级高级路由（Location 规则） ====================

/// Location 规则：挂在域名路由下，支持路径级的 redirect/proxy/rewrite
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct LocationRule {
    #[serde(default)]
    pub id: i64,
    pub domain: String,
    /// 路径匹配模式：精确路径如 /.well-known/caldav，或前缀如 /api/
    pub path_pattern: String,
    /// prefix（前缀匹配）或 exact（精确匹配）
    #[serde(default = "default_match_type")]
    pub match_type: String,
    /// redirect / proxy / rewrite
    pub action: String,
    /// redirect 动作：重定向目标 URL（支持 $scheme://$host 前缀变量）
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// redirect 动作：状态码 301/302/307/308
    #[serde(default = "default_redirect_status")]
    pub redirect_status: u16,
    /// proxy 动作：转发到不同的上游地址
    #[serde(default)]
    pub upstream: Option<String>,
    /// rewrite 动作：正则表达式
    #[serde(default)]
    pub rewrite_pattern: Option<String>,
    /// rewrite 动作：替换字符串
    #[serde(default)]
    pub rewrite_replacement: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 优先级，数值越大越先匹配
    #[serde(default)]
    pub priority: i32,
    /// 路径级 ACL 覆盖：有值时忽略 SNI 级 ACL，使用此列表
    /// HTTPS/HSTS/min_http_version 等设置始终沿用 SNI 级
    #[serde(default)]
    pub acl_overrides: Option<Vec<RouteAclRule>>,
    /// 路径级规则组绑定：有值时忽略 SNI 级规则组，使用此列表
    #[serde(default)]
    pub group_overrides: Option<Vec<i64>>,
    /// 路径级缓存覆盖：None 表示继承 SNI 级，Some(true) 启用，Some(false) 禁用
    #[serde(default)]
    pub cache_enabled: Option<bool>,
    /// 路径级缓存 TTL（秒）：None 表示继承 SNI 级
    #[serde(default)]
    pub cache_ttl_seconds: Option<u32>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

fn default_match_type() -> String {
    "prefix".to_string()
}

fn default_redirect_status() -> u16 {
    301
}

fn default_custom_status_code() -> u16 {
    0
}
