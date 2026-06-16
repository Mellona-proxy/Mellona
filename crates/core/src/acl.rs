use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AccessRule {
    pub id: Option<i64>,
    pub name: String,
    pub rule_type: String,
    pub source: String,
    pub cidr: String,
    pub country_code: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
#[derive(Default)]
pub enum AccessMode {
    #[serde(rename = "disabled")]
    #[default]
    Disabled,
    #[serde(rename = "whitelist")]
    Whitelist,
    #[serde(rename = "blacklist")]
    Blacklist,
}

impl AccessMode {
    pub fn parse_name(s: &str) -> Self {
        match s {
            "whitelist" => Self::Whitelist,
            "blacklist" => Self::Blacklist,
            _ => Self::Disabled,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Disabled => "disabled",
            Self::Whitelist => "whitelist",
            Self::Blacklist => "blacklist",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
#[derive(Default)]
pub enum AccessDenyAction {
    #[serde(rename = "444")]
    #[default]
    Close,
    #[serde(rename = "403")]
    Forbidden,
}

impl AccessDenyAction {
    pub fn parse_name(s: &str) -> Self {
        match s {
            "403" => Self::Forbidden,
            _ => Self::Close,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Close => "444",
            Self::Forbidden => "403",
        }
    }
}

pub trait IpAccessMatcher: Send + Sync {
    fn matches(&self, ip: &IpAddr) -> bool;
}

pub struct CidrMatcher {
    networks: Vec<IpNet>,
}

impl CidrMatcher {
    pub fn new(cidrs: &[String]) -> Result<Self, String> {
        let mut networks = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            let net: IpNet = cidr
                .parse()
                .map_err(|e| format!("无效的 CIDR '{}': {}", cidr, e))?;
            networks.push(net);
        }
        Ok(Self { networks })
    }

    pub fn from_rules(rules: &[AccessRule]) -> Result<Self, String> {
        let cidrs: Vec<String> = rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.cidr.clone())
            .collect();
        Self::new(&cidrs)
    }
}

impl IpAccessMatcher for CidrMatcher {
    fn matches(&self, ip: &IpAddr) -> bool {
        for net in &self.networks {
            if net.contains(ip) {
                return true;
            }
        }
        false
    }
}

pub struct AccessChecker {
    mode: AccessMode,
    deny_action: AccessDenyAction,
    whitelist: Option<Box<dyn IpAccessMatcher>>,
    blacklist: Option<Box<dyn IpAccessMatcher>>,
}

impl AccessChecker {
    pub fn new(
        mode: AccessMode,
        deny_action: AccessDenyAction,
        whitelist: Option<Box<dyn IpAccessMatcher>>,
        blacklist: Option<Box<dyn IpAccessMatcher>>,
    ) -> Self {
        Self {
            mode,
            deny_action,
            whitelist,
            blacklist,
        }
    }

    pub fn check(&self, ip: &IpAddr) -> AccessCheckResult {
        if self.mode == AccessMode::Disabled {
            return AccessCheckResult::Allow;
        }

        match self.mode {
            AccessMode::Whitelist => {
                if let Some(ref wl) = self.whitelist
                    && wl.matches(ip)
                {
                    return AccessCheckResult::Allow;
                }
                AccessCheckResult::Deny(self.deny_action.clone())
            }
            AccessMode::Blacklist => {
                if let Some(ref bl) = self.blacklist
                    && bl.matches(ip)
                {
                    return AccessCheckResult::Deny(self.deny_action.clone());
                }
                AccessCheckResult::Allow
            }
            AccessMode::Disabled => AccessCheckResult::Allow,
        }
    }
}

#[derive(Debug, Clone)]
pub enum AccessCheckResult {
    Allow,
    Deny(AccessDenyAction),
}

pub fn normalize_cidr(cidr: &str) -> Result<String, String> {
    if let Ok(net) = cidr.parse::<IpNet>() {
        return Ok(net.to_string());
    }
    if let Ok(ip) = cidr.parse::<IpAddr>() {
        let net = match ip {
            IpAddr::V4(_) => format!("{}/32", ip),
            IpAddr::V6(_) => format!("{}/128", ip),
        };
        let parsed: IpNet = net.parse().map_err(|e| format!("无效的 CIDR: {}", e))?;
        return Ok(parsed.to_string());
    }
    Err(format!("无效的 IP 地址或 CIDR: {}", cidr))
}

pub fn validate_cidr(cidr: &str) -> Result<(), String> {
    normalize_cidr(cidr).map(|_| ())
}

pub fn build_access_checker(
    mode: &AccessMode,
    deny_action: &AccessDenyAction,
    whitelist_rules: &[AccessRule],
    blacklist_rules: &[AccessRule],
) -> Result<AccessChecker, String> {
    let whitelist = if !whitelist_rules.is_empty() {
        Some(Box::new(CidrMatcher::from_rules(whitelist_rules)?) as Box<dyn IpAccessMatcher>)
    } else {
        None
    };

    let blacklist = if !blacklist_rules.is_empty() {
        Some(Box::new(CidrMatcher::from_rules(blacklist_rules)?) as Box<dyn IpAccessMatcher>)
    } else {
        None
    };

    Ok(AccessChecker::new(
        mode.clone(),
        deny_action.clone(),
        whitelist,
        blacklist,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── normalize_cidr 测试 ────────────────────────────────────────

    #[test]
    fn test_normalize_cidr_ipv4() {
        assert_eq!(normalize_cidr("10.0.0.0/8").unwrap(), "10.0.0.0/8");
        assert_eq!(normalize_cidr("192.168.1.0/24").unwrap(), "192.168.1.0/24");
    }

    #[test]
    fn test_normalize_cidr_single_ip_v4() {
        assert_eq!(normalize_cidr("10.0.0.1").unwrap(), "10.0.0.1/32");
    }

    #[test]
    fn test_normalize_cidr_single_ip_v6() {
        assert_eq!(normalize_cidr("::1").unwrap(), "::1/128");
    }

    #[test]
    fn test_normalize_cidr_ipv6() {
        assert_eq!(normalize_cidr("fe80::/10").unwrap(), "fe80::/10");
    }

    #[test]
    fn test_normalize_cidr_invalid() {
        assert!(normalize_cidr("not-an-ip").is_err());
        assert!(normalize_cidr("999.999.999.999").is_err());
    }

    #[test]
    fn test_validate_cidr_valid() {
        assert!(validate_cidr("10.0.0.0/8").is_ok());
        assert!(validate_cidr("192.168.1.1").is_ok());
    }

    // ── CidrMatcher 测试 ───────────────────────────────────────────

    #[test]
    fn test_cidr_matcher_ipv4_in_range() {
        let matcher = CidrMatcher::new(&["10.0.0.0/8".to_string()]).unwrap();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matcher.matches(&ip));
    }

    #[test]
    fn test_cidr_matcher_ipv4_not_in_range() {
        let matcher = CidrMatcher::new(&["10.0.0.0/8".to_string()]).unwrap();
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(!matcher.matches(&ip));
    }

    #[test]
    fn test_cidr_matcher_ipv6() {
        let matcher = CidrMatcher::new(&["fe80::/10".to_string()]).unwrap();
        let ip: IpAddr = "fe80::1".parse().unwrap();
        assert!(matcher.matches(&ip));
        let ip_outside: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(!matcher.matches(&ip_outside));
    }

    #[test]
    fn test_cidr_matcher_single_ip() {
        let matcher = CidrMatcher::new(&["192.168.1.100/32".to_string()]).unwrap();
        let ip_match: IpAddr = "192.168.1.100".parse().unwrap();
        let ip_no_match: IpAddr = "192.168.1.101".parse().unwrap();
        assert!(matcher.matches(&ip_match));
        assert!(!matcher.matches(&ip_no_match));
    }

    #[test]
    fn test_cidr_matcher_multiple_cidrs() {
        let matcher = CidrMatcher::new(&[
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ])
        .unwrap();
        assert!(matcher.matches(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(matcher.matches(&"172.16.0.1".parse::<IpAddr>().unwrap()));
        assert!(matcher.matches(&"192.168.0.1".parse::<IpAddr>().unwrap()));
        assert!(!matcher.matches(&"8.8.8.8".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_cidr_matcher_from_rules_filters_disabled() {
        let rules = vec![
            AccessRule {
                id: Some(1),
                name: "active".to_string(),
                rule_type: "whitelist".to_string(),
                source: "cidr".to_string(),
                cidr: "10.0.0.0/8".to_string(),
                country_code: None,
                description: None,
                enabled: true,
            },
            AccessRule {
                id: Some(2),
                name: "disabled".to_string(),
                rule_type: "whitelist".to_string(),
                source: "cidr".to_string(),
                cidr: "172.16.0.0/12".to_string(),
                country_code: None,
                description: None,
                enabled: false,
            },
        ];
        let matcher = CidrMatcher::from_rules(&rules).unwrap();
        assert!(matcher.matches(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!matcher.matches(&"172.16.0.1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_cidr_matcher_invalid_cidr() {
        assert!(CidrMatcher::new(&["invalid".to_string()]).is_err());
    }

    #[test]
    fn test_cidr_matcher_empty() {
        let matcher = CidrMatcher::new(&[]).unwrap();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!matcher.matches(&ip));
    }

    // ── AccessChecker 三模式测试 ──────────────────────────────────

    fn make_wl_matcher(cidrs: &[&str]) -> Box<dyn IpAccessMatcher> {
        let cidrs: Vec<String> = cidrs.iter().map(|s| s.to_string()).collect();
        Box::new(CidrMatcher::new(&cidrs).unwrap())
    }

    #[test]
    fn test_access_checker_disabled_always_allow() {
        let checker = AccessChecker::new(AccessMode::Disabled, AccessDenyAction::Close, None, None);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(matches!(checker.check(&ip), AccessCheckResult::Allow));
    }

    #[test]
    fn test_access_checker_whitelist_allow() {
        let wl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            Some(wl),
            None,
        );
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(checker.check(&ip), AccessCheckResult::Allow));
    }

    #[test]
    fn test_access_checker_whitelist_deny() {
        let wl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            Some(wl),
            None,
        );
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip),
            AccessCheckResult::Deny(AccessDenyAction::Forbidden)
        ));
    }

    #[test]
    fn test_access_checker_whitelist_no_rules_deny() {
        let checker =
            AccessChecker::new(AccessMode::Whitelist, AccessDenyAction::Close, None, None);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip),
            AccessCheckResult::Deny(AccessDenyAction::Close)
        ));
    }

    #[test]
    fn test_access_checker_blacklist_deny() {
        let bl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Blacklist,
            AccessDenyAction::Close,
            None,
            Some(bl),
        );
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip),
            AccessCheckResult::Deny(AccessDenyAction::Close)
        ));
    }

    #[test]
    fn test_access_checker_blacklist_allow() {
        let bl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Blacklist,
            AccessDenyAction::Forbidden,
            None,
            Some(bl),
        );
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(matches!(checker.check(&ip), AccessCheckResult::Allow));
    }

    #[test]
    fn test_access_checker_blacklist_no_rules_allow() {
        let checker =
            AccessChecker::new(AccessMode::Blacklist, AccessDenyAction::Close, None, None);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(checker.check(&ip), AccessCheckResult::Allow));
    }

    #[test]
    fn test_access_checker_deny_action_close() {
        let wl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Close,
            Some(wl),
            None,
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        if let AccessCheckResult::Deny(action) = checker.check(&ip) {
            assert_eq!(action, AccessDenyAction::Close);
        } else {
            panic!("Expected Deny");
        }
    }

    #[test]
    fn test_access_checker_deny_action_forbidden() {
        let wl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            Some(wl),
            None,
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        if let AccessCheckResult::Deny(action) = checker.check(&ip) {
            assert_eq!(action, AccessDenyAction::Forbidden);
        } else {
            panic!("Expected Deny");
        }
    }

    // ── AccessMode / AccessDenyAction 序列化测试 ──────────────────

    #[test]
    fn test_access_mode_from_str() {
        assert_eq!(AccessMode::parse_name("whitelist"), AccessMode::Whitelist);
        assert_eq!(AccessMode::parse_name("blacklist"), AccessMode::Blacklist);
        assert_eq!(AccessMode::parse_name("disabled"), AccessMode::Disabled);
        assert_eq!(AccessMode::parse_name("anything"), AccessMode::Disabled);
    }

    #[test]
    fn test_access_mode_as_str() {
        assert_eq!(AccessMode::Whitelist.as_str(), "whitelist");
        assert_eq!(AccessMode::Blacklist.as_str(), "blacklist");
        assert_eq!(AccessMode::Disabled.as_str(), "disabled");
    }

    #[test]
    fn test_access_deny_action_from_str() {
        assert_eq!(
            AccessDenyAction::parse_name("403"),
            AccessDenyAction::Forbidden
        );
        assert_eq!(AccessDenyAction::parse_name("444"), AccessDenyAction::Close);
        assert_eq!(
            AccessDenyAction::parse_name("other"),
            AccessDenyAction::Close
        );
    }

    #[test]
    fn test_access_deny_action_as_str() {
        assert_eq!(AccessDenyAction::Forbidden.as_str(), "403");
        assert_eq!(AccessDenyAction::Close.as_str(), "444");
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_acl_empty_whitelist() {
        // 空白名单 + whitelist 模式 = 拒绝所有
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            None,
            None,
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let result = checker.check(&ip);
        assert!(
            matches!(result, AccessCheckResult::Deny(_)),
            "空白名单应拒绝所有 IP"
        );
    }

    #[test]
    fn test_acl_empty_blacklist() {
        // 空黑名单 + blacklist 模式 = 允许所有
        let checker = AccessChecker::new(
            AccessMode::Blacklist,
            AccessDenyAction::Forbidden,
            None,
            None,
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let result = checker.check(&ip);
        assert!(
            matches!(result, AccessCheckResult::Allow),
            "空黑名单应允许所有 IP"
        );
    }

    #[test]
    fn test_acl_disabled_allows_all() {
        // Disabled 模式允许所有
        let checker = AccessChecker::new(
            AccessMode::Disabled,
            AccessDenyAction::Forbidden,
            None,
            None,
        );
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(matches!(checker.check(&ip), AccessCheckResult::Allow));
    }

    #[test]
    fn test_acl_invalid_cidr_returns_error() {
        // 无效 CIDR 应返回错误而非 panic
        let cidrs = vec!["not-a-cidr".to_string()];
        let result = CidrMatcher::new(&cidrs);
        assert!(result.is_err(), "无效 CIDR 应返回错误");
    }

    #[test]
    fn test_acl_ipv6_in_whitelist() {
        let wl = make_wl_matcher(&["::1/128", "fd00::/64"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            Some(wl),
            None,
        );
        let loopback: IpAddr = "::1".parse().unwrap();
        let ula: IpAddr = "fd00::1".parse().unwrap();
        let external: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(matches!(checker.check(&loopback), AccessCheckResult::Allow));
        assert!(matches!(checker.check(&ula), AccessCheckResult::Allow));
        assert!(matches!(
            checker.check(&external),
            AccessCheckResult::Deny(_)
        ));
    }

    #[test]
    fn test_acl_whitelist_ipv4_in_ipv6_cidr() {
        // IPv4 地址不应匹配纯 IPv6 CIDR
        let wl = make_wl_matcher(&["fd00::/64"]);
        let checker = AccessChecker::new(
            AccessMode::Whitelist,
            AccessDenyAction::Forbidden,
            Some(wl),
            None,
        );
        let ipv4: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(checker.check(&ipv4), AccessCheckResult::Deny(_)));
    }

    #[test]
    fn test_acl_blacklist_deny_action_close() {
        let bl = make_wl_matcher(&["10.0.0.0/8"]);
        let checker = AccessChecker::new(
            AccessMode::Blacklist,
            AccessDenyAction::Close,
            None,
            Some(bl),
        );
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let result = checker.check(&ip);
        assert!(matches!(
            result,
            AccessCheckResult::Deny(AccessDenyAction::Close)
        ));
    }
}
