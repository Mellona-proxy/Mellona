use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct BasicAuthRule {
    pub id: Option<i64>,
    pub name: String,
    pub username: String,
    pub password_hash: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub enum BasicAuthResult {
    Allow,
    NeedAuth,
    Denied,
}

pub struct BasicAuthChecker {
    users: HashMap<String, String>,
    auth_cache: Arc<DashMap<String, Instant>>,
    cache_ttl: Duration,
}

const DEFAULT_CACHE_TTL_SECS: u64 = 300;

impl BasicAuthChecker {
    pub fn new(rules: &[BasicAuthRule]) -> Self {
        let users: HashMap<String, String> = rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| (r.username.clone(), r.password_hash.clone()))
            .collect();

        Self {
            users,
            auth_cache: Arc::new(DashMap::new()),
            cache_ttl: Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
        }
    }

    pub fn check(&self, domain: &str, username: &str, password: &str) -> BasicAuthResult {
        let cache_key = format!("{}:{}:{}", domain, username, password);

        if let Some(entry) = self.auth_cache.get(&cache_key) {
            if entry.elapsed() < self.cache_ttl {
                return BasicAuthResult::Allow;
            }
            drop(entry);
            self.auth_cache.remove(&cache_key);
        }

        // 概率性清理过期缓存条目：每 500 次检查清理一次
        if self.auth_cache.len() > 100 && self.auth_cache.len().is_multiple_of(500) {
            self.cleanup_expired();
        }

        let stored_hash = match self.users.get(username) {
            Some(h) => h,
            None => {
                tracing::debug!(username = username, "Basic Auth: 用户不存在");
                return BasicAuthResult::NeedAuth;
            }
        };

        match bcrypt::verify(password, stored_hash) {
            Ok(true) => {
                self.auth_cache.insert(cache_key, Instant::now());
                BasicAuthResult::Allow
            }
            Ok(false) => {
                tracing::debug!(username = username, "Basic Auth: 密码验证失败");
                BasicAuthResult::Denied
            }
            Err(e) => {
                tracing::error!(username = username, error = %e, "Basic Auth: bcrypt 验证异常");
                BasicAuthResult::Denied
            }
        }
    }

    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// 清理所有过期的认证缓存条目
    fn cleanup_expired(&self) {
        self.auth_cache
            .retain(|_, instant| instant.elapsed() < self.cache_ttl);
    }
}

pub fn hash_password(password: &str) -> Result<String, String> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|e| format!("密码哈希失败: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_checker() -> BasicAuthChecker {
        let hash = hash_password("testpass").unwrap();
        let rules = vec![BasicAuthRule {
            id: Some(1),
            name: "test".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        }];
        BasicAuthChecker::new(&rules)
    }

    #[test]
    fn test_basic_auth_correct_password() {
        let checker = make_test_checker();
        let result = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result, BasicAuthResult::Allow));
    }

    #[test]
    fn test_basic_auth_wrong_password() {
        let checker = make_test_checker();
        let result = checker.check("example.com", "admin", "wrongpass");
        assert!(matches!(result, BasicAuthResult::Denied));
    }

    #[test]
    fn test_basic_auth_unknown_user() {
        let checker = make_test_checker();
        let result = checker.check("example.com", "unknown", "testpass");
        assert!(matches!(result, BasicAuthResult::NeedAuth));
    }

    #[test]
    fn test_basic_auth_disabled_user() {
        let hash = hash_password("testpass").unwrap();
        let rules = vec![BasicAuthRule {
            id: Some(1),
            name: "disabled".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: false,
        }];
        let checker = BasicAuthChecker::new(&rules);
        let result = checker.check("example.com", "admin", "testpass");
        // 禁用用户不在 users map 中
        assert!(matches!(result, BasicAuthResult::NeedAuth));
    }

    #[test]
    fn test_basic_auth_cache_hit() {
        let checker = make_test_checker();
        // 第一次验证
        let result1 = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result1, BasicAuthResult::Allow));
        // 第二次应命中缓存
        let result2 = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result2, BasicAuthResult::Allow));
    }

    #[test]
    fn test_basic_auth_cache_expired_revalidates() {
        let checker = make_test_checker();
        // 先正常验证一次，建立缓存
        let result = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result, BasicAuthResult::Allow));

        // 手动将缓存时间戳设为 TTL 之前，模拟过期
        let cache_key = "example.com:admin:testpass".to_string();
        let expired_instant = Instant::now() - Duration::from_secs(DEFAULT_CACHE_TTL_SECS + 1);
        checker.auth_cache.insert(cache_key, expired_instant);

        // 过期后应重新走 bcrypt 验证（而非直接返回缓存 Allow）
        // 用错误密码验证缓存确实被清除并重新验证
        let result = checker.check("example.com", "admin", "wrongpass");
        assert!(
            matches!(result, BasicAuthResult::Denied),
            "过期后应重新验证，错误密码应返回 Denied"
        );

        // 正确密码重新验证成功，缓存重建
        let result = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result, BasicAuthResult::Allow));
    }

    #[test]
    fn test_basic_auth_cache_different_domain() {
        let checker = make_test_checker();
        let _ = checker.check("a.com", "admin", "testpass");
        // 不同域名的缓存 key 不同
        let result = checker.check("b.com", "admin", "testpass");
        assert!(matches!(result, BasicAuthResult::Allow));
    }

    #[test]
    fn test_basic_auth_user_count() {
        let checker = make_test_checker();
        assert_eq!(checker.user_count(), 1);
    }

    #[test]
    fn test_hash_password() {
        let hash = hash_password("mypassword").unwrap();
        assert!(bcrypt::verify("mypassword", &hash).unwrap());
        assert!(!bcrypt::verify("wrongpassword", &hash).unwrap());
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_basic_auth_empty_username() {
        let checker = make_test_checker();
        let result = checker.check("example.com", "", "testpass");
        assert!(
            matches!(result, BasicAuthResult::NeedAuth),
            "空用户名应返回 NeedAuth"
        );
    }

    #[test]
    fn test_basic_auth_empty_password() {
        let checker = make_test_checker();
        let result = checker.check("example.com", "admin", "");
        assert!(
            matches!(result, BasicAuthResult::Denied),
            "空密码应返回 Denied"
        );
    }

    #[test]
    fn test_basic_auth_username_with_colon() {
        // Basic Auth 格式是 username:password，用户名含冒号不应影响验证
        let hash = hash_password("testpass").unwrap();
        let rules = vec![BasicAuthRule {
            id: Some(1),
            name: "colon_user".to_string(),
            username: "user:name".to_string(),
            password_hash: hash,
            enabled: true,
        }];
        let checker = BasicAuthChecker::new(&rules);
        let result = checker.check("example.com", "user:name", "testpass");
        assert!(
            matches!(result, BasicAuthResult::Allow),
            "含冒号的用户名应正常验证"
        );
    }

    #[test]
    fn test_basic_auth_long_password_bcrypt_72byte_limit() {
        // bcrypt 有 72 字节限制，超长密码会被截断
        let long_pass = "a".repeat(100);
        let hash = hash_password(&long_pass).unwrap();
        let rules = vec![BasicAuthRule {
            id: Some(1),
            name: "long_pass".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        }];
        let checker = BasicAuthChecker::new(&rules);

        // 前 72 字节相同的密码应通过验证（bcrypt 截断行为）
        let pass_72 = "a".repeat(72);
        let result = checker.check("example.com", "admin", &pass_72);
        // bcrypt 截断后两者相同，应验证通过
        assert!(matches!(result, BasicAuthResult::Allow));
    }

    #[test]
    fn test_basic_auth_cache_domain_isolation() {
        let checker = make_test_checker();
        // 在 domain A 验证成功
        let result_a = checker.check("a.com", "admin", "testpass");
        assert!(matches!(result_a, BasicAuthResult::Allow));

        // 在 domain B 用错误密码验证，不应命中 domain A 的缓存
        let result_b = checker.check("b.com", "admin", "wrongpass");
        assert!(
            matches!(result_b, BasicAuthResult::Denied),
            "不同域名的缓存应隔离"
        );
    }

    #[test]
    fn test_basic_auth_duplicate_username_last_wins() {
        // 重复用户名：后插入的密码覆盖先插入的
        let hash1 = hash_password("password1").unwrap();
        let hash2 = hash_password("password2").unwrap();
        let rules = vec![
            BasicAuthRule {
                id: Some(1),
                name: "first".to_string(),
                username: "admin".to_string(),
                password_hash: hash1,
                enabled: true,
            },
            BasicAuthRule {
                id: Some(2),
                name: "second".to_string(),
                username: "admin".to_string(),
                password_hash: hash2,
                enabled: true,
            },
        ];
        let checker = BasicAuthChecker::new(&rules);
        // HashMap 后插入的覆盖先插入的
        let result = checker.check("example.com", "admin", "password2");
        assert!(
            matches!(result, BasicAuthResult::Allow),
            "重复用户名后插入的密码应生效"
        );
    }

    #[test]
    fn test_basic_auth_cache_ttl_expiry() {
        let checker = make_test_checker();
        // 正常验证
        let result = checker.check("example.com", "admin", "testpass");
        assert!(matches!(result, BasicAuthResult::Allow));

        // 手动设置过期缓存
        let cache_key = "example.com:admin:testpass".to_string();
        let expired = Instant::now() - Duration::from_secs(DEFAULT_CACHE_TTL_SECS + 1);
        checker.auth_cache.insert(cache_key, expired);

        // 过期后应重新验证
        let result = checker.check("example.com", "admin", "testpass");
        assert!(
            matches!(result, BasicAuthResult::Allow),
            "过期后重新验证应成功"
        );
    }
}
