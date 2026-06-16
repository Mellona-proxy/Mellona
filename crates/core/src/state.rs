use crate::cache::{CachePathIndex, CachePolicyTable, DiskCache};
use crate::config::AppConfig;
use crate::event_bus::{EventBus, EventBusRef};
use crate::load_balance::CircuitBreakerTable;
use crate::rule_group::{RuleGroupChecker, SingleRuleChecker};
use crate::types::*;
use arc_swap::ArcSwap;
use openssl::pkey::PKey;
use openssl::x509::X509;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_util::sync::CancellationToken;

pub struct MmdbReader {
    pub reader: maxminddb::Reader<maxminddb::Mmap>,
    pub modified: std::time::SystemTime,
}

pub type MmdbState = Arc<ArcSwap<Option<Arc<MmdbReader>>>>;

pub type SettingsCache = Arc<dashmap::DashMap<String, String>>;
pub type RuleGroupCheckerTable = Arc<dashmap::DashMap<i64, Arc<RuleGroupChecker>>>;
pub type DomainRuleGroupsTable = Arc<dashmap::DashMap<String, Vec<i64>>>;
pub type DomainAclRulesTable = Arc<dashmap::DashMap<String, Vec<Arc<SingleRuleChecker>>>>;
/// Location 级 ACL 检查器：location_rule_id -> Vec<SingleRuleChecker>
pub type LocationAclCheckersTable = Arc<dashmap::DashMap<i64, Vec<Arc<SingleRuleChecker>>>>;

/// Per-route 实时统计（纯内存，重启清零）
#[derive(Debug, Default)]
pub struct RouteStats {
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    pub total_latency_ns: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
}

impl RouteStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> RouteStatsSnapshot {
        let requests = self.requests.load(Ordering::Relaxed);
        let errors = self.errors.load(Ordering::Relaxed);
        let total_latency_ns = self.total_latency_ns.load(Ordering::Relaxed);
        let bytes_sent = self.bytes_sent.load(Ordering::Relaxed);
        let bytes_received = self.bytes_received.load(Ordering::Relaxed);
        let avg_latency_ms = total_latency_ns
            .checked_div(requests)
            .map(|v| v as f64 / 1_000_000.0)
            .unwrap_or(0.0);
        let error_rate = if requests > 0 {
            errors as f64 / requests as f64 * 100.0
        } else {
            0.0
        };
        RouteStatsSnapshot {
            requests,
            errors,
            avg_latency_ms,
            error_rate,
            bytes_sent,
            bytes_received,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RouteStatsSnapshot {
    pub requests: u64,
    pub errors: u64,
    pub avg_latency_ms: f64,
    pub error_rate: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

pub type RouteStatsTable = Arc<dashmap::DashMap<String, Arc<RouteStats>>>;

pub struct ProxyMetrics {
    pub total_requests: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub active_connections: AtomicU64,
    /// Per-route 实时统计
    pub route_stats: RouteStatsTable,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    pub fn new() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            route_stats: Arc::new(dashmap::DashMap::new()),
        }
    }

    pub fn record_request(
        &self,
        status: u16,
        bytes_sent: u64,
        bytes_received: u64,
        matched_route: bool,
    ) {
        self.record_request_with_route(
            status,
            bytes_sent,
            bytes_received,
            matched_route,
            None,
            None,
        );
    }

    pub fn record_request_with_route(
        &self,
        status: u16,
        bytes_sent: u64,
        bytes_received: u64,
        matched_route: bool,
        route_name: Option<&str>,
        latency_ms: Option<f64>,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if matched_route {
            if (200..300).contains(&status) {
                self.status_2xx.fetch_add(1, Ordering::Relaxed);
            } else if (400..500).contains(&status) {
                self.status_4xx.fetch_add(1, Ordering::Relaxed);
            } else if status >= 500 {
                self.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.bytes_sent.fetch_add(bytes_sent, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(bytes_received, Ordering::Relaxed);

        // Per-route 统计
        if let Some(name) = route_name {
            let stats = self
                .route_stats
                .entry(name.to_string())
                .or_insert_with(|| Arc::new(RouteStats::new()));
            stats.requests.fetch_add(1, Ordering::Relaxed);
            if status >= 400 {
                stats.errors.fetch_add(1, Ordering::Relaxed);
            }
            stats.bytes_sent.fetch_add(bytes_sent, Ordering::Relaxed);
            stats
                .bytes_received
                .fetch_add(bytes_received, Ordering::Relaxed);
            if let Some(lat) = latency_ms {
                stats
                    .total_latency_ns
                    .fetch_add((lat * 1_000_000.0) as u64, Ordering::Relaxed);
            }
        }
    }

    pub fn get_route_stats(&self, route_name: &str) -> Option<RouteStatsSnapshot> {
        self.route_stats.get(route_name).map(|s| s.snapshot())
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_4xx: self.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.status_5xx.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot_and_reset(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            total_requests: self.total_requests.swap(0, Ordering::Relaxed),
            status_2xx: self.status_2xx.swap(0, Ordering::Relaxed),
            status_4xx: self.status_4xx.swap(0, Ordering::Relaxed),
            status_5xx: self.status_5xx.swap(0, Ordering::Relaxed),
            bytes_sent: self.bytes_sent.swap(0, Ordering::Relaxed),
            bytes_received: self.bytes_received.swap(0, Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }

    /// 只重置状态码计数器（用于小时级统计刷写），保留 bytes_sent/received 累计值
    pub fn snapshot_and_reset_status(&self) -> (u64, u64, u64) {
        (
            self.status_2xx.swap(0, Ordering::Relaxed),
            self.status_4xx.swap(0, Ordering::Relaxed),
            self.status_5xx.swap(0, Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricsSnapshot {
    pub total_requests: u64,
    pub status_2xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_connections: u64,
}

pub struct SharedState {
    pub routes: RouteTable,
    pub certs: CertTable,
    pub streams: StreamTable,
    pub stream_handles: StreamHandles,
    pub acme_tokens: AcmeTokenTable,
    pub issue_status: Arc<dashmap::DashMap<String, IssueStatus>>,
    pub login_attempts: LoginAttempts,
    pub token_version: Arc<AtomicU64>,
    pub settings_cache: SettingsCache,
    pub rule_group_checkers: RuleGroupCheckerTable,
    pub domain_rule_groups: DomainRuleGroupsTable,
    pub domain_acl_rules: DomainAclRulesTable,
    /// Location 级 ACL 检查器
    pub location_acl_checkers: LocationAclCheckersTable,
    pub mmdb_state: MmdbState,
    pub config: Arc<AppConfig>,
    pub shutdown: CancellationToken,
    pub metrics: Arc<ProxyMetrics>,
    pub circuit_breakers: CircuitBreakerTable,
    pub cache: Arc<DiskCache>,
    pub cache_policies: CachePolicyTable,
    pub cache_path_index: CachePathIndex,
    /// 金丝雀发布权重表：domain -> GradualWeight
    pub canary_weights: Arc<dashmap::DashMap<String, crate::load_balance::GradualWeight>>,
    /// 事件总线：所有模块通过此总线发射事件，消费者（审计日志、通知队列等）订阅
    pub event_bus: EventBusRef,
}

impl SharedState {
    pub fn new(config: AppConfig) -> Self {
        let cache_dir = config
            .db_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/app/data"))
            .join("cache");
        Self {
            routes: Arc::new(dashmap::DashMap::new()),
            certs: Arc::new(dashmap::DashMap::new()),
            streams: Arc::new(dashmap::DashMap::new()),
            stream_handles: Arc::new(dashmap::DashMap::new()),
            acme_tokens: Arc::new(dashmap::DashMap::new()),
            issue_status: Arc::new(dashmap::DashMap::new()),
            login_attempts: Arc::new(dashmap::DashMap::new()),
            token_version: Arc::new(AtomicU64::new(1)),
            settings_cache: Arc::new(dashmap::DashMap::new()),
            rule_group_checkers: Arc::new(dashmap::DashMap::new()),
            domain_rule_groups: Arc::new(dashmap::DashMap::new()),
            domain_acl_rules: Arc::new(dashmap::DashMap::new()),
            location_acl_checkers: Arc::new(dashmap::DashMap::new()),
            mmdb_state: Arc::new(ArcSwap::from_pointee(None)),
            config: Arc::new(config),
            shutdown: CancellationToken::new(),
            metrics: Arc::new(ProxyMetrics::new()),
            circuit_breakers: Arc::new(dashmap::DashMap::new()),
            cache: Arc::new(
                DiskCache::new(cache_dir.to_str().unwrap_or("/app/data/cache")).unwrap_or_else(
                    |_| {
                        let _ = std::fs::create_dir_all(&cache_dir);
                        DiskCache::new(cache_dir.to_str().unwrap_or("/app/data/cache")).unwrap()
                    },
                ),
            ),
            cache_policies: Arc::new(dashmap::DashMap::new()),
            cache_path_index: Arc::new(dashmap::DashMap::new()),
            canary_weights: Arc::new(dashmap::DashMap::new()),
            event_bus: Arc::new(EventBus::new(1024)),
        }
    }

    pub fn get_setting(&self, key: &str) -> Option<String> {
        self.settings_cache.get(key).map(|v| v.value().clone())
    }

    pub fn set_setting(&self, key: &str, value: &str) {
        self.settings_cache
            .insert(key.to_string(), value.to_string());
    }

    pub fn remove_setting(&self, key: &str) {
        self.settings_cache.remove(key);
    }

    /// 获取指定域名的 health_webhook_url
    pub fn get_health_webhook_url(&self, domain: &str) -> Option<String> {
        self.routes
            .get(domain)
            .and_then(|r| r.health_webhook_url.clone())
    }

    /// 路由级 Webhook 通知（向后兼容，用户在路由配置的 health_webhook_url）
    pub fn send_health_webhook(&self, transition: &crate::load_balance::CircuitBreakerTransition) {
        let webhook_url = match self.get_health_webhook_url(&transition.domain) {
            Some(url) => url,
            None => return,
        };

        let payload = serde_json::json!({
            "event": "circuit_breaker_state_change",
            "domain": transition.domain,
            "target": transition.target,
            "old_state": transition.old_state,
            "new_state": transition.new_state,
            "timestamp": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        });

        let body = match serde_json::to_string(&payload) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(domain = %transition.domain, error = %e, "Webhook 序列化失败");
                return;
            }
        };

        tracing::debug!(
            domain = %transition.domain,
            target = %transition.target,
            old = %transition.old_state,
            new = %transition.new_state,
            url = %webhook_url,
            "发送健康状态 Webhook 通知"
        );

        let url = webhook_url.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            match client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("User-Agent", "Mellona-Health-Webhook/1.0")
                .body(body)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_success() {
                        tracing::debug!(url = %url, status = %resp.status(), "Webhook 发送成功");
                    } else {
                        tracing::warn!(url = %url, status = %resp.status(), "Webhook 响应非 2xx");
                    }
                }
                Err(e) => {
                    tracing::warn!(url = %url, error = %e, "Webhook 发送失败");
                }
            }
        });
    }

    pub fn load_cert(
        cert_path: &str,
        key_path: &str,
    ) -> Result<(X509, Vec<X509>, PKey<openssl::pkey::Private>), crate::error::CoreError> {
        crate::path_util::validate_resolved_cert_path(cert_path).map_err(|e| {
            crate::error::CoreError::CertLoad {
                path: cert_path.into(),
                reason: e,
            }
        })?;
        crate::path_util::validate_resolved_cert_path(key_path).map_err(|e| {
            crate::error::CoreError::CertLoad {
                path: key_path.into(),
                reason: e,
            }
        })?;
        let cert_bytes = std::fs::read(cert_path)?;
        let mut all_certs = X509::stack_from_pem(&cert_bytes)?;
        if all_certs.is_empty() {
            return Err(crate::error::CoreError::CertLoad {
                path: cert_path.into(),
                reason: "证书文件为空".to_string(),
            });
        }
        let leaf = all_certs.remove(0);
        let chain = all_certs;
        let key_bytes = std::fs::read(key_path)?;
        let key = PKey::private_key_from_pem(&key_bytes)?;
        Ok((leaf, chain, key))
    }

    /// 从 X509 证书中提取元数据（颁发者、指纹、到期时间）
    pub fn extract_cert_meta(leaf: &X509) -> Result<CertMeta, crate::error::CoreError> {
        let expires_at = {
            let na = leaf.not_after();
            let s = na.to_string();
            // openssl Asn1Time 输出格式如 "Jun 25 03:14:07 2025 GMT"，转为 ISO 8601
            match chrono::NaiveDateTime::parse_from_str(&s, "%b %d %H:%M:%S %Y GMT") {
                Ok(dt) => Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                Err(_) => Some(s), // 解析失败时保留原始字符串
            }
        };
        let issuer = leaf
            .issuer_name()
            .entries()
            .fold(String::new(), |mut acc, entry| {
                if !acc.is_empty() {
                    acc.push_str(", ");
                }
                let nid_name = entry.object().nid().short_name().unwrap_or("?");
                acc.push_str(&format!(
                    "{}={}",
                    nid_name,
                    String::from_utf8_lossy(entry.data().as_slice())
                ));
                acc
            });
        let fingerprint = {
            use openssl::hash::MessageDigest;
            let fp = leaf.digest(MessageDigest::sha256())?;
            fp.iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(":")
        };
        Ok(CertMeta {
            expires_at,
            issuer: if issuer.is_empty() {
                None
            } else {
                Some(issuer)
            },
            fingerprint: Some(fingerprint),
        })
    }
}
