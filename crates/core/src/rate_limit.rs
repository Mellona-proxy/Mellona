use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct RateLimitRule {
    pub id: Option<i64>,
    pub name: String,
    pub scope: String,
    pub requests_per_minute: u32,
    pub burst: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub enum RateLimitScope {
    #[serde(rename = "ip")]
    Ip,
    #[serde(rename = "domain")]
    Domain,
}

impl RateLimitScope {
    pub fn parse_name(s: &str) -> Self {
        match s {
            "domain" => Self::Domain,
            _ => Self::Ip,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Ip => "ip",
            Self::Domain => "domain",
        }
    }
}

#[derive(Debug, Clone)]
pub enum RateLimitResult {
    Allow,
    Limited { retry_after_secs: u32 },
}

struct TokenBucket {
    tokens: f64,
    max_tokens: f64,
    refill_per_second: f64,
    last_refill: Instant,
    last_access: Instant,
}

impl TokenBucket {
    fn new(max_tokens: f64, refill_per_second: f64) -> Self {
        Self {
            tokens: max_tokens,
            max_tokens,
            refill_per_second,
            last_refill: Instant::now(),
            last_access: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        self.last_access = now;
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_second).min(self.max_tokens);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn retry_after_secs(&self) -> u32 {
        if self.refill_per_second <= 0.0 {
            return 60;
        }
        let needed = 1.0 - self.tokens;
        (needed / self.refill_per_second).ceil() as u32
    }
}

pub struct RateLimiter {
    domain_bucket: Option<Mutex<TokenBucket>>,
    ip_buckets: DashMap<String, TokenBucket>,
    ip_rpm: u32,
    ip_burst: u32,
    total_allowed: AtomicU64,
    total_limited: AtomicU64,
}

impl RateLimiter {
    pub fn new(rules: &[RateLimitRule]) -> Self {
        let mut ip_rpm = 0u32;
        let mut ip_burst = 0u32;
        let mut domain_rpm = 0u32;
        let mut domain_burst = 0u32;

        for rule in rules {
            if !rule.enabled {
                continue;
            }
            match RateLimitScope::parse_name(&rule.scope) {
                RateLimitScope::Ip => {
                    ip_rpm = rule.requests_per_minute;
                    ip_burst = rule.burst;
                }
                RateLimitScope::Domain => {
                    domain_rpm = rule.requests_per_minute;
                    domain_burst = rule.burst;
                }
            }
        }

        let domain_bucket = if domain_rpm > 0 {
            Some(Mutex::new(TokenBucket::new(
                domain_burst.max(1) as f64,
                domain_rpm as f64 / 60.0,
            )))
        } else {
            None
        };

        Self {
            domain_bucket,
            ip_buckets: DashMap::new(),
            ip_rpm,
            ip_burst,
            total_allowed: AtomicU64::new(0),
            total_limited: AtomicU64::new(0),
        }
    }

    pub fn check(&self, ip: &str) -> RateLimitResult {
        if self.ip_rpm > 0 {
            let mut entry = self.ip_buckets.entry(ip.to_string()).or_insert_with(|| {
                TokenBucket::new(self.ip_burst.max(1) as f64, self.ip_rpm as f64 / 60.0)
            });

            if !entry.try_consume() {
                self.total_limited.fetch_add(1, Ordering::Relaxed);
                // 概率性清理：每 1000 次限流检查一次过期桶
                if self
                    .total_limited
                    .load(Ordering::Relaxed)
                    .is_multiple_of(1000)
                {
                    self.cleanup_stale();
                }
                return RateLimitResult::Limited {
                    retry_after_secs: entry.retry_after_secs(),
                };
            }
        }

        if let Some(ref bucket) = self.domain_bucket
            && let Ok(mut guard) = bucket.lock()
            && !guard.try_consume()
        {
            self.total_limited.fetch_add(1, Ordering::Relaxed);
            return RateLimitResult::Limited {
                retry_after_secs: guard.retry_after_secs(),
            };
        }

        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        RateLimitResult::Allow
    }

    pub fn has_any_limit(&self) -> bool {
        self.ip_rpm > 0 || self.domain_bucket.is_some()
    }

    /// 清理超过 10 分钟未访问的 IP 令牌桶，防止内存泄漏
    pub fn cleanup_stale(&self) {
        let stale_timeout = std::time::Duration::from_secs(600);
        self.ip_buckets
            .retain(|_, bucket| bucket.last_access.elapsed() < stale_timeout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── TokenBucket 测试 ───────────────────────────────────────────

    #[test]
    fn test_token_bucket_initial_full() {
        let mut bucket = TokenBucket::new(5.0, 1.0);
        // 初始满桶，可以消费
        for _ in 0..5 {
            assert!(bucket.try_consume());
        }
        // 耗尽后不可消费
        assert!(!bucket.try_consume());
    }

    #[test]
    fn test_token_bucket_refill() {
        let mut bucket = TokenBucket::new(5.0, 60.0); // 60 tokens/sec
        // 耗尽
        for _ in 0..5 {
            bucket.try_consume();
        }
        assert!(!bucket.try_consume());

        // 等待一小段时间让令牌恢复
        std::thread::sleep(std::time::Duration::from_millis(100));

        // 应该有恢复的令牌
        assert!(bucket.try_consume());
    }

    #[test]
    fn test_token_bucket_max_cap() {
        let mut bucket = TokenBucket::new(3.0, 1000.0); // 高恢复率
        // 耗尽
        for _ in 0..3 {
            bucket.try_consume();
        }
        // 等待较长时间，令牌不应超过 max
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut count = 0;
        while bucket.try_consume() {
            count += 1;
        }
        assert!(count <= 3, "令牌不应超过最大容量，实际消费了 {} 次", count);
    }

    #[test]
    fn test_token_bucket_retry_after() {
        let mut bucket = TokenBucket::new(1.0, 1.0); // 1 token/sec, max 1
        // 初始满桶，retry_after 应为 0
        assert_eq!(bucket.retry_after_secs(), 0);
        // 耗尽后 retry_after 应 > 0
        bucket.try_consume();
        let secs = bucket.retry_after_secs();
        assert!(secs > 0, "耗尽后 retry_after 应大于 0，实际为 {}", secs);
    }

    // ── RateLimiter 测试 ───────────────────────────────────────────

    #[test]
    fn test_rate_limiter_no_rules() {
        let limiter = RateLimiter::new(&[]);
        assert!(!limiter.has_any_limit());
        // 无限制时始终允许
        let result = limiter.check("10.0.0.1");
        assert!(matches!(result, RateLimitResult::Allow));
    }

    #[test]
    fn test_rate_limiter_ip_limit() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "ip_limit".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 5,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);
        assert!(limiter.has_any_limit());

        // burst=5，前5次允许
        for _ in 0..5 {
            let result = limiter.check("10.0.0.1");
            assert!(matches!(result, RateLimitResult::Allow));
        }
        // 第6次被限流
        let result = limiter.check("10.0.0.1");
        assert!(matches!(result, RateLimitResult::Limited { .. }));
    }

    #[test]
    fn test_rate_limiter_ip_limit_per_ip() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "ip_limit".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 2,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);

        // IP1 用完配额
        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        assert!(matches!(
            limiter.check("10.0.0.1"),
            RateLimitResult::Limited { .. }
        ));

        // IP2 仍有配额
        assert!(matches!(limiter.check("10.0.0.2"), RateLimitResult::Allow));
    }

    #[test]
    fn test_rate_limiter_domain_limit() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "domain_limit".to_string(),
            scope: "domain".to_string(),
            requests_per_minute: 60,
            burst: 3,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);

        // Domain 限流对所有 IP 共享
        for _ in 0..3 {
            assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        }
        // 超限
        assert!(matches!(
            limiter.check("10.0.0.2"),
            RateLimitResult::Limited { .. }
        ));
    }

    #[test]
    fn test_rate_limiter_disabled_rule() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "disabled".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 1,
            burst: 1,
            enabled: false,
        }];
        let limiter = RateLimiter::new(&rules);
        assert!(!limiter.has_any_limit());
    }

    #[test]
    fn test_rate_limiter_limited_retry_after() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "ip_limit".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 1,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);

        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        if let RateLimitResult::Limited { retry_after_secs } = limiter.check("10.0.0.1") {
            assert!(retry_after_secs > 0, "retry_after 应大于 0");
        } else {
            panic!("Expected Limited");
        }
    }

    // ── RateLimitScope 测试 ────────────────────────────────────────

    #[test]
    fn test_rate_limit_scope_from_str() {
        assert_eq!(RateLimitScope::parse_name("ip"), RateLimitScope::Ip);
        assert_eq!(RateLimitScope::parse_name("domain"), RateLimitScope::Domain);
        assert_eq!(RateLimitScope::parse_name("other"), RateLimitScope::Ip);
    }

    #[test]
    fn test_rate_limit_scope_as_str() {
        assert_eq!(RateLimitScope::Ip.as_str(), "ip");
        assert_eq!(RateLimitScope::Domain.as_str(), "domain");
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_token_bucket_burst_zero() {
        // burst=0 时 max_tokens=max(0,1)=1.0，初始可消费 1 次
        let mut bucket = TokenBucket::new(1.0, 1.0); // burst 被 max(1) 保护
        assert!(bucket.try_consume());
        assert!(!bucket.try_consume());
    }

    #[test]
    fn test_rate_limiter_burst_zero() {
        // burst=0 时，RateLimiter::new 中 burst.max(1) = 1
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "zero_burst".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 0,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);
        // burst=0 → max_tokens=1（max(0,1)），第一次允许
        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        // 第二次被限流
        assert!(matches!(
            limiter.check("10.0.0.1"),
            RateLimitResult::Limited { .. }
        ));
    }

    #[test]
    fn test_rate_limiter_rpm_zero() {
        // requests_per_minute=0 时，该规则被忽略（不创建 bucket）
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "zero_rpm".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 0,
            burst: 5,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);
        assert!(!limiter.has_any_limit());
        // 无限制，始终允许
        for _ in 0..100 {
            assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        }
    }

    #[test]
    fn test_rate_limiter_mixed_enabled_disabled() {
        // 1 enabled + 1 disabled
        let rules = vec![
            RateLimitRule {
                id: Some(1),
                name: "disabled".to_string(),
                scope: "ip".to_string(),
                requests_per_minute: 1,
                burst: 1,
                enabled: false,
            },
            RateLimitRule {
                id: Some(2),
                name: "enabled".to_string(),
                scope: "ip".to_string(),
                requests_per_minute: 60,
                burst: 2,
                enabled: true,
            },
        ];
        let limiter = RateLimiter::new(&rules);
        assert!(limiter.has_any_limit());
        // burst=2
        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        assert!(matches!(
            limiter.check("10.0.0.1"),
            RateLimitResult::Limited { .. }
        ));
    }

    #[test]
    fn test_rate_limiter_ip_and_domain_combined() {
        // 同时配置 IP 限流和 Domain 限流
        let rules = vec![
            RateLimitRule {
                id: Some(1),
                name: "ip_limit".to_string(),
                scope: "ip".to_string(),
                requests_per_minute: 60,
                burst: 5,
                enabled: true,
            },
            RateLimitRule {
                id: Some(2),
                name: "domain_limit".to_string(),
                scope: "domain".to_string(),
                requests_per_minute: 60,
                burst: 3,
                enabled: true,
            },
        ];
        let limiter = RateLimiter::new(&rules);
        assert!(limiter.has_any_limit());

        // Domain 限流对所有 IP 共享，burst=3
        for _ in 0..3 {
            assert!(matches!(limiter.check("10.0.0.1"), RateLimitResult::Allow));
        }
        // 第 4 次被 domain 限流
        assert!(matches!(
            limiter.check("10.0.0.2"),
            RateLimitResult::Limited { .. }
        ));
    }

    #[test]
    fn test_token_bucket_max_cap_no_overflow() {
        // 令牌恢复不应超过 max_tokens
        let mut bucket = TokenBucket::new(3.0, 10000.0); // 高恢复率
        // 耗尽
        for _ in 0..3 {
            bucket.try_consume();
        }
        // 等待较长时间
        std::thread::sleep(std::time::Duration::from_millis(100));
        // 最多只能消费 max_tokens 个
        let mut count = 0;
        while bucket.try_consume() {
            count += 1;
        }
        assert!(count <= 3, "令牌不应超过最大容量，实际消费了 {} 次", count);
    }

    #[test]
    fn test_rate_limiter_cleanup_stale() {
        let rules = vec![RateLimitRule {
            id: Some(1),
            name: "ip_limit".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 100,
            enabled: true,
        }];
        let limiter = RateLimiter::new(&rules);

        // 创建多个 IP 桶
        for i in 0..10 {
            limiter.check(&format!("10.0.0.{}", i));
        }
        assert_eq!(limiter.ip_buckets.len(), 10);

        // 清理（虽然桶刚创建不会过期，但验证清理不崩溃）
        limiter.cleanup_stale();
    }
}
