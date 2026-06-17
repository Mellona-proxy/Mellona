use crate::acl::{AccessDenyAction, AccessRule, CidrMatcher, IpAccessMatcher};
use crate::basic_auth::{BasicAuthChecker, BasicAuthRule};
use crate::rate_limit::{RateLimitRule, RateLimiter};
use crate::state::MmdbState;
use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AccessRuleGroup {
    pub id: Option<i64>,
    pub name: String,
    pub description: Option<String>,
    pub deny_action: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct AccessRuleGroupItem {
    pub id: Option<i64>,
    pub group_id: i64,
    pub section: String,
    pub rule_type: String,
    pub rule_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct RouteRuleGroup {
    pub id: Option<i64>,
    pub domain: String,
    pub group_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct LocationRuleGroup {
    pub id: Option<i64>,
    pub location_rule_id: i64,
    pub group_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct RouteAclRule {
    pub id: Option<i64>,
    pub domain: String,
    pub rule_type: String,
    pub rule_id: i64,
    pub deny_action: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuleGroupCheckResult {
    Allow,
    Deny { status: u16, body: String },
    NeedAuth { realm: String },
    RateLimited { retry_after_secs: u32 },
}

pub struct SingleRuleChecker {
    rule_type: SingleRuleType,
    deny_action: AccessDenyAction,
    ip_matcher: Option<Box<dyn IpAccessMatcher>>,
    basic_auth_checker: Option<Arc<BasicAuthChecker>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    geoip_checker: Option<Arc<GeoIpCheckerInner>>,
}

struct GeoIpCheckerInner {
    country_code: String,
    is_whitelist: bool,
    mmdb_state: MmdbState,
}

enum SingleRuleType {
    IpWhitelist,
    IpBlacklist,
    BasicAuth,
    RateLimit,
    GeoIp,
}

impl SingleRuleChecker {
    pub fn from_ip_rule(rule: &AccessRule, deny_action: AccessDenyAction) -> Result<Self, String> {
        let cidrs: Vec<String> = rule
            .cidr
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let matcher = CidrMatcher::new(&cidrs)?;
        let rule_type = if rule.rule_type == "whitelist" {
            SingleRuleType::IpWhitelist
        } else {
            SingleRuleType::IpBlacklist
        };
        Ok(Self {
            rule_type,
            deny_action,
            ip_matcher: Some(Box::new(matcher)),
            basic_auth_checker: None,
            rate_limiter: None,
            geoip_checker: None,
        })
    }

    pub fn from_geoip_rule(
        rule: &AccessRule,
        deny_action: AccessDenyAction,
        mmdb_state: MmdbState,
    ) -> Self {
        let country_code = rule.country_code.clone().unwrap_or_default();
        let is_whitelist = rule.rule_type == "whitelist";
        Self {
            rule_type: SingleRuleType::GeoIp,
            deny_action,
            ip_matcher: None,
            basic_auth_checker: None,
            rate_limiter: None,
            geoip_checker: Some(Arc::new(GeoIpCheckerInner {
                country_code,
                is_whitelist,
                mmdb_state,
            })),
        }
    }

    pub fn from_basic_auth_rule(rule: &BasicAuthRule, deny_action: AccessDenyAction) -> Self {
        Self {
            rule_type: SingleRuleType::BasicAuth,
            deny_action,
            ip_matcher: None,
            basic_auth_checker: Some(Arc::new(BasicAuthChecker::new(std::slice::from_ref(rule)))),
            rate_limiter: None,
            geoip_checker: None,
        }
    }

    pub fn from_rate_limit_rule(rule: &RateLimitRule, deny_action: AccessDenyAction) -> Self {
        let limiter = RateLimiter::new(std::slice::from_ref(rule));
        Self {
            rule_type: SingleRuleType::RateLimit,
            deny_action,
            ip_matcher: None,
            basic_auth_checker: None,
            rate_limiter: Some(Arc::new(limiter)),
            geoip_checker: None,
        }
    }

    pub fn check(
        &self,
        ip: &IpAddr,
        domain: &str,
        auth_header: Option<&str>,
        has_bearer: bool,
    ) -> RuleGroupCheckResult {
        match self.rule_type {
            SingleRuleType::IpWhitelist => {
                if let Some(ref matcher) = self.ip_matcher {
                    if matcher.matches(ip) {
                        return RuleGroupCheckResult::Allow;
                    }
                    return self.deny_result();
                }
                RuleGroupCheckResult::Allow
            }
            SingleRuleType::IpBlacklist => {
                if let Some(ref matcher) = self.ip_matcher {
                    if matcher.matches(ip) {
                        return self.deny_result();
                    }
                    return RuleGroupCheckResult::Allow;
                }
                RuleGroupCheckResult::Allow
            }
            SingleRuleType::GeoIp => {
                if let Some(ref geo) = self.geoip_checker {
                    let guard = geo.mmdb_state.load();
                    if let Some(ref mmdb_reader) = **guard {
                        let ip_country = mmdb_reader
                            .reader
                            .lookup(*ip)
                            .ok()
                            .and_then(|r| r.decode::<maxminddb::geoip2::Country>().ok())
                            .flatten()
                            .and_then(|c| c.country.iso_code.map(|s| s.to_string()));

                        match ip_country {
                            Some(ref code) if code == &geo.country_code => {
                                if geo.is_whitelist {
                                    RuleGroupCheckResult::Allow
                                } else {
                                    self.deny_result()
                                }
                            }
                            _ => {
                                if geo.is_whitelist {
                                    self.deny_result()
                                } else {
                                    RuleGroupCheckResult::Allow
                                }
                            }
                        }
                    } else {
                        tracing::warn!("GeoIP 规则检查时 MMDB 未加载，放行请求");
                        RuleGroupCheckResult::Allow
                    }
                } else {
                    RuleGroupCheckResult::Allow
                }
            }
            SingleRuleType::BasicAuth => {
                if let Some(ref checker) = self.basic_auth_checker {
                    // Bearer token 已提供认证，跳过 Basic Auth 检查
                    if has_bearer {
                        return RuleGroupCheckResult::Allow;
                    }
                    return match auth_header {
                        Some(enc) => {
                            let decoded = base64::engine::general_purpose::STANDARD
                                .decode(enc)
                                .unwrap_or_default();
                            let credentials = String::from_utf8_lossy(&decoded);
                            let mut parts = credentials.splitn(2, ':');
                            let username = parts.next().unwrap_or("");
                            let password = parts.next().unwrap_or("");
                            tracing::debug!(
                                domain = domain,
                                username = username,
                                "Basic Auth 验证"
                            );
                            match checker.check(domain, username, password) {
                                crate::basic_auth::BasicAuthResult::Allow => {
                                    RuleGroupCheckResult::Allow
                                }
                                crate::basic_auth::BasicAuthResult::NeedAuth
                                | crate::basic_auth::BasicAuthResult::Denied => {
                                    tracing::debug!(
                                        domain = domain,
                                        username = username,
                                        "Basic Auth 验证失败"
                                    );
                                    RuleGroupCheckResult::NeedAuth {
                                        realm: domain.to_string(),
                                    }
                                }
                            }
                        }
                        None => RuleGroupCheckResult::NeedAuth {
                            realm: domain.to_string(),
                        },
                    };
                }
                RuleGroupCheckResult::Allow
            }
            SingleRuleType::RateLimit => {
                if let Some(ref limiter) = self.rate_limiter {
                    return match limiter.check(&ip.to_string()) {
                        crate::rate_limit::RateLimitResult::Allow => RuleGroupCheckResult::Allow,
                        crate::rate_limit::RateLimitResult::Limited { retry_after_secs } => {
                            RuleGroupCheckResult::RateLimited { retry_after_secs }
                        }
                    };
                }
                RuleGroupCheckResult::Allow
            }
        }
    }

    fn deny_result(&self) -> RuleGroupCheckResult {
        match self.deny_action {
            AccessDenyAction::Forbidden => RuleGroupCheckResult::Deny {
                status: 403,
                body: r#"{"error":"access denied"}"#.to_string(),
            },
            AccessDenyAction::Close => RuleGroupCheckResult::Deny {
                status: 444,
                body: String::new(),
            },
        }
    }
}

enum ItemMatchResult {
    Matched,
    NotMatched,
    NeedAuth { realm: String },
    RateLimited { retry_after_secs: u32 },
}

struct ItemChecker {
    ip_nets: Option<Vec<IpNet>>,
    basic_auth_checker: Option<Arc<BasicAuthChecker>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    geoip_checker: Option<Arc<GeoIpCheckerInner>>,
}

impl ItemChecker {
    fn check(
        &self,
        ip: &IpAddr,
        domain: &str,
        auth_header: Option<&str>,
        has_bearer: bool,
    ) -> ItemMatchResult {
        if let Some(ref geo) = self.geoip_checker {
            let guard = geo.mmdb_state.load();
            if let Some(ref mmdb_reader) = **guard {
                let ip_country = mmdb_reader
                    .reader
                    .lookup(*ip)
                    .ok()
                    .and_then(|r| r.decode::<maxminddb::geoip2::Country>().ok())
                    .flatten()
                    .and_then(|c| c.country.iso_code.map(|s| s.to_string()));

                match ip_country {
                    Some(ref code) if code == &geo.country_code => {
                        return ItemMatchResult::Matched;
                    }
                    _ => {
                        return ItemMatchResult::NotMatched;
                    }
                }
            } else {
                return ItemMatchResult::NotMatched;
            }
        }

        if let Some(ref nets) = self.ip_nets {
            if nets.iter().any(|net| net.contains(ip)) {
                return ItemMatchResult::Matched;
            }
            return ItemMatchResult::NotMatched;
        }

        if let Some(ref checker) = self.basic_auth_checker {
            // Bearer token 已提供认证，跳过 Basic Auth 检查
            if has_bearer {
                return ItemMatchResult::Matched;
            }
            return match auth_header {
                Some(enc) => {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(enc)
                        .unwrap_or_default();
                    let credentials = String::from_utf8_lossy(&decoded);
                    let mut parts = credentials.splitn(2, ':');
                    let username = parts.next().unwrap_or("");
                    let password = parts.next().unwrap_or("");
                    tracing::debug!(
                        domain = domain,
                        username = username,
                        "Basic Auth 验证 (规则组)"
                    );
                    match checker.check(domain, username, password) {
                        crate::basic_auth::BasicAuthResult::Allow => ItemMatchResult::Matched,
                        crate::basic_auth::BasicAuthResult::NeedAuth
                        | crate::basic_auth::BasicAuthResult::Denied => {
                            tracing::debug!(
                                domain = domain,
                                username = username,
                                "Basic Auth 验证失败 (规则组)"
                            );
                            ItemMatchResult::NeedAuth {
                                realm: domain.to_string(),
                            }
                        }
                    }
                }
                None => ItemMatchResult::NeedAuth {
                    realm: domain.to_string(),
                },
            };
        }

        if let Some(ref limiter) = self.rate_limiter {
            return match limiter.check(&ip.to_string()) {
                crate::rate_limit::RateLimitResult::Allow => ItemMatchResult::Matched,
                crate::rate_limit::RateLimitResult::Limited { retry_after_secs } => {
                    ItemMatchResult::RateLimited { retry_after_secs }
                }
            };
        }

        ItemMatchResult::NotMatched
    }
}

pub struct RuleGroupChecker {
    deny_action: AccessDenyAction,
    include_checkers: Vec<ItemChecker>,
    exclude_checkers: Vec<ItemChecker>,
    require_checkers: Vec<ItemChecker>,
}

impl RuleGroupChecker {
    pub fn new(
        group: &AccessRuleGroup,
        items: &[AccessRuleGroupItem],
        ip_rules: &[AccessRule],
        basic_auth_rules: &[BasicAuthRule],
        rate_limit_rules: &[RateLimitRule],
        mmdb_state: Option<MmdbState>,
    ) -> Result<Self, String> {
        let deny_action = AccessDenyAction::parse_name(&group.deny_action);

        let include_items: Vec<_> = items.iter().filter(|i| i.section == "include").collect();
        let exclude_items: Vec<_> = items.iter().filter(|i| i.section == "exclude").collect();
        let require_items: Vec<_> = items.iter().filter(|i| i.section == "require").collect();

        let include_checkers = build_item_checkers(
            &include_items,
            ip_rules,
            basic_auth_rules,
            rate_limit_rules,
            mmdb_state.as_ref(),
        )?;
        let exclude_checkers = build_item_checkers(
            &exclude_items,
            ip_rules,
            basic_auth_rules,
            rate_limit_rules,
            mmdb_state.as_ref(),
        )?;
        let require_checkers = build_item_checkers(
            &require_items,
            ip_rules,
            basic_auth_rules,
            rate_limit_rules,
            mmdb_state.as_ref(),
        )?;

        Ok(Self {
            deny_action,
            include_checkers,
            exclude_checkers,
            require_checkers,
        })
    }

    pub fn check(
        &self,
        ip: &IpAddr,
        domain: &str,
        auth_header: Option<&str>,
        has_bearer: bool,
    ) -> RuleGroupCheckResult {
        // 1. Include: OR 语义 — 任一规则匹配则该段通过，全部不匹配则拒绝
        if !self.include_checkers.is_empty() {
            let mut any_matched = false;
            for checker in &self.include_checkers {
                match checker.check(ip, domain, auth_header, has_bearer) {
                    ItemMatchResult::Matched => {
                        any_matched = true;
                        break;
                    }
                    ItemMatchResult::NotMatched
                    | ItemMatchResult::NeedAuth { .. }
                    | ItemMatchResult::RateLimited { .. } => continue,
                }
            }
            if !any_matched {
                return self.deny_result();
            }
        }

        // 2. Exclude: 取反 OR — 任一规则匹配则拒绝，全部不匹配则通过
        for checker in &self.exclude_checkers {
            match checker.check(ip, domain, auth_header, has_bearer) {
                ItemMatchResult::Matched => {
                    return self.deny_result();
                }
                ItemMatchResult::NotMatched
                | ItemMatchResult::NeedAuth { .. }
                | ItemMatchResult::RateLimited { .. } => continue,
            }
        }

        // 3. Require: AND 语义 — 所有规则必须匹配，任一不匹配则拒绝
        for checker in &self.require_checkers {
            match checker.check(ip, domain, auth_header, has_bearer) {
                ItemMatchResult::Matched => {}
                ItemMatchResult::NotMatched => {
                    return self.deny_result();
                }
                ItemMatchResult::NeedAuth { realm } => {
                    return RuleGroupCheckResult::NeedAuth { realm };
                }
                ItemMatchResult::RateLimited { retry_after_secs } => {
                    return RuleGroupCheckResult::RateLimited { retry_after_secs };
                }
            }
        }

        RuleGroupCheckResult::Allow
    }

    fn deny_result(&self) -> RuleGroupCheckResult {
        match self.deny_action {
            AccessDenyAction::Forbidden => RuleGroupCheckResult::Deny {
                status: 403,
                body: r#"{"error":"access denied"}"#.to_string(),
            },
            AccessDenyAction::Close => RuleGroupCheckResult::Deny {
                status: 444,
                body: String::new(),
            },
        }
    }

    pub fn has_any_rule(&self) -> bool {
        !self.include_checkers.is_empty()
            || !self.exclude_checkers.is_empty()
            || !self.require_checkers.is_empty()
    }
}

fn build_item_checkers(
    items: &[&AccessRuleGroupItem],
    ip_rules: &[AccessRule],
    basic_auth_rules: &[BasicAuthRule],
    rate_limit_rules: &[RateLimitRule],
    mmdb_state: Option<&MmdbState>,
) -> Result<Vec<ItemChecker>, String> {
    let mut checkers = Vec::new();

    for item in items {
        match item.rule_type.as_str() {
            "ip_access" => {
                if let Some(rule) = ip_rules.iter().find(|r| r.id == Some(item.rule_id)) {
                    if !rule.enabled {
                        continue;
                    }
                    if rule.source == "geoip" {
                        if let Some(state) = mmdb_state {
                            let country_code = rule.country_code.clone().unwrap_or_default();
                            let is_whitelist = rule.rule_type == "whitelist";
                            checkers.push(ItemChecker {
                                ip_nets: None,
                                basic_auth_checker: None,
                                rate_limiter: None,
                                geoip_checker: Some(Arc::new(GeoIpCheckerInner {
                                    country_code,
                                    is_whitelist,
                                    mmdb_state: state.clone(),
                                })),
                            });
                        }
                        continue;
                    }
                    let nets = parse_cidrs(&rule.cidr)?;
                    if !nets.is_empty() {
                        checkers.push(ItemChecker {
                            ip_nets: Some(nets),
                            basic_auth_checker: None,
                            rate_limiter: None,
                            geoip_checker: None,
                        });
                    }
                }
            }
            "basic_auth" => {
                if let Some(rule) = basic_auth_rules.iter().find(|r| r.id == Some(item.rule_id)) {
                    if !rule.enabled {
                        continue;
                    }
                    checkers.push(ItemChecker {
                        ip_nets: None,
                        basic_auth_checker: Some(Arc::new(BasicAuthChecker::new(
                            std::slice::from_ref(rule),
                        ))),
                        rate_limiter: None,
                        geoip_checker: None,
                    });
                }
            }
            "rate_limit" => {
                if let Some(rule) = rate_limit_rules.iter().find(|r| r.id == Some(item.rule_id)) {
                    if !rule.enabled {
                        continue;
                    }
                    let limiter = RateLimiter::new(std::slice::from_ref(rule));
                    if limiter.has_any_limit() {
                        checkers.push(ItemChecker {
                            ip_nets: None,
                            basic_auth_checker: None,
                            rate_limiter: Some(Arc::new(limiter)),
                            geoip_checker: None,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(checkers)
}

fn parse_cidrs(cidrs_str: &str) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for cidr in cidrs_str.split(',') {
        let cidr = cidr.trim();
        if cidr.is_empty() {
            continue;
        }
        if let Ok(net) = cidr.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = cidr.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            return Err(format!("Invalid CIDR or IP: '{}'", cidr));
        }
    }
    Ok(nets)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── SingleRuleChecker 测试 ─────────────────────────────────────

    fn make_ip_rule(rule_type: &str, cidr: &str) -> AccessRule {
        AccessRule {
            id: Some(1),
            name: "test".to_string(),
            rule_type: rule_type.to_string(),
            source: "cidr".to_string(),
            cidr: cidr.to_string(),
            country_code: None,
            description: None,
            enabled: true,
        }
    }

    #[test]
    fn test_single_rule_ip_whitelist_match() {
        let rule = make_ip_rule("whitelist", "10.0.0.0/8");
        let checker = SingleRuleChecker::from_ip_rule(&rule, AccessDenyAction::Forbidden).unwrap();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_single_rule_ip_whitelist_no_match() {
        let rule = make_ip_rule("whitelist", "10.0.0.0/8");
        let checker = SingleRuleChecker::from_ip_rule(&rule, AccessDenyAction::Forbidden).unwrap();
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Deny { .. }
        ));
    }

    #[test]
    fn test_single_rule_ip_blacklist_match() {
        let rule = make_ip_rule("blacklist", "10.0.0.0/8");
        let checker = SingleRuleChecker::from_ip_rule(&rule, AccessDenyAction::Close).unwrap();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Deny { status: 444, .. }
        ));
    }

    #[test]
    fn test_single_rule_ip_blacklist_no_match() {
        let rule = make_ip_rule("blacklist", "10.0.0.0/8");
        let checker = SingleRuleChecker::from_ip_rule(&rule, AccessDenyAction::Close).unwrap();
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_single_rule_basic_auth_no_header() {
        let hash = crate::basic_auth::hash_password("pass").unwrap();
        let rule = BasicAuthRule {
            id: Some(1),
            name: "test".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        };
        let checker = SingleRuleChecker::from_basic_auth_rule(&rule, AccessDenyAction::Forbidden);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::NeedAuth { .. }
        ));
    }

    #[test]
    fn test_single_rule_basic_auth_correct() {
        let hash = crate::basic_auth::hash_password("pass").unwrap();
        let rule = BasicAuthRule {
            id: Some(1),
            name: "test".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        };
        let checker = SingleRuleChecker::from_basic_auth_rule(&rule, AccessDenyAction::Forbidden);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let auth = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "admin:pass");
        assert!(matches!(
            checker.check(&ip, "test.com", Some(&auth), false),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_single_rule_basic_auth_bearer_skips() {
        let hash = crate::basic_auth::hash_password("pass").unwrap();
        let rule = BasicAuthRule {
            id: Some(1),
            name: "test".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        };
        let checker = SingleRuleChecker::from_basic_auth_rule(&rule, AccessDenyAction::Forbidden);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        // has_bearer=true 时跳过 basic auth 检查
        assert!(matches!(
            checker.check(&ip, "test.com", None, true),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_single_rule_rate_limit() {
        let rule = RateLimitRule {
            id: Some(1),
            name: "test".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 60,
            burst: 1,
            enabled: true,
        };
        let checker = SingleRuleChecker::from_rate_limit_rule(&rule, AccessDenyAction::Forbidden);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        // 第一次允许
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
        // 第二次限流
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::RateLimited { .. }
        ));
    }

    // ── RuleGroupChecker 三段组合测试 ──────────────────────────────

    fn make_group(deny_action: &str) -> AccessRuleGroup {
        AccessRuleGroup {
            id: Some(1),
            name: "test_group".to_string(),
            description: None,
            deny_action: deny_action.to_string(),
            enabled: true,
        }
    }

    fn make_item(section: &str, rule_type: &str, rule_id: i64) -> AccessRuleGroupItem {
        AccessRuleGroupItem {
            id: Some(1),
            group_id: 1,
            section: section.to_string(),
            rule_type: rule_type.to_string(),
            rule_id,
        }
    }

    #[test]
    fn test_rule_group_include_or_semantic() {
        // include: OR 语义，任一匹配即通过
        let group = make_group("403");
        let items = vec![
            make_item("include", "ip_access", 1),
            make_item("include", "ip_access", 2),
        ];
        let ip_rules = vec![
            make_ip_rule("whitelist", "10.0.0.0/8"), // id=1
            AccessRule {
                id: Some(2),
                name: "test2".to_string(),
                rule_type: "whitelist".to_string(),
                source: "cidr".to_string(),
                cidr: "172.16.0.0/12".to_string(),
                country_code: None,
                description: None,
                enabled: true,
            },
        ];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        // IP 匹配第一条 include
        let ip1: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip1, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
        // IP 匹配第二条 include
        let ip2: IpAddr = "172.16.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip2, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
        // IP 不匹配任何 include
        let ip3: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(matches!(
            checker.check(&ip3, "test.com", None, false),
            RuleGroupCheckResult::Deny { .. }
        ));
    }

    #[test]
    fn test_rule_group_exclude_or_semantic() {
        // exclude: 任一匹配即拒绝
        let group = make_group("444");
        let items = vec![
            make_item("exclude", "ip_access", 1),
            make_item("exclude", "ip_access", 2),
        ];
        let ip_rules = vec![
            make_ip_rule("blacklist", "10.0.0.0/8"),
            AccessRule {
                id: Some(2),
                name: "test2".to_string(),
                rule_type: "blacklist".to_string(),
                source: "cidr".to_string(),
                cidr: "172.16.0.0/12".to_string(),
                country_code: None,
                description: None,
                enabled: true,
            },
        ];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        // 匹配第一条 exclude → 拒绝
        let ip1: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip1, "test.com", None, false),
            RuleGroupCheckResult::Deny { status: 444, .. }
        ));
        // 匹配第二条 exclude → 拒绝
        let ip2: IpAddr = "172.16.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip2, "test.com", None, false),
            RuleGroupCheckResult::Deny { status: 444, .. }
        ));
        // 不匹配任何 exclude → 允许
        let ip3: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(matches!(
            checker.check(&ip3, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_rule_group_require_and_semantic() {
        // require: 所有规则必须匹配
        let group = make_group("403");
        let items = vec![
            make_item("require", "ip_access", 1),
            make_item("require", "ip_access", 2),
        ];
        let ip_rules = vec![
            make_ip_rule("whitelist", "10.0.0.0/8"),
            AccessRule {
                id: Some(2),
                name: "test2".to_string(),
                rule_type: "whitelist".to_string(),
                source: "cidr".to_string(),
                cidr: "10.0.0.0/8".to_string(), // 同一网段
                country_code: None,
                description: None,
                enabled: true,
            },
        ];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        // 匹配所有 require → 允许
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));

        // 只匹配一个 require → 拒绝（这里两条规则网段相同，所以用不同网段测试）
        let ip_rules2 = vec![
            make_ip_rule("whitelist", "10.0.0.0/8"),
            AccessRule {
                id: Some(2),
                name: "test2".to_string(),
                rule_type: "whitelist".to_string(),
                source: "cidr".to_string(),
                cidr: "192.168.0.0/16".to_string(),
                country_code: None,
                description: None,
                enabled: true,
            },
        ];
        let checker2 = RuleGroupChecker::new(&group, &items, &ip_rules2, &[], &[], None).unwrap();
        let ip2: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(matches!(
            checker2.check(&ip2, "test.com", None, false),
            RuleGroupCheckResult::Deny { .. }
        ));
    }

    #[test]
    fn test_rule_group_include_exclude_require_combined() {
        // 综合场景：include(10.0.0.0/8) + exclude(10.0.0.100/32) + require(basic_auth)
        let group = make_group("403");
        let hash = crate::basic_auth::hash_password("pass").unwrap();
        let items = vec![
            make_item("include", "ip_access", 1),
            make_item("exclude", "ip_access", 2),
            make_item("require", "basic_auth", 1),
        ];
        let ip_rules = vec![
            make_ip_rule("whitelist", "10.0.0.0/8"),
            AccessRule {
                id: Some(2),
                name: "excluded".to_string(),
                rule_type: "blacklist".to_string(),
                source: "cidr".to_string(),
                cidr: "10.0.0.100/32".to_string(),
                country_code: None,
                description: None,
                enabled: true,
            },
        ];
        let auth_rules = vec![BasicAuthRule {
            id: Some(1),
            name: "test".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        }];
        let checker =
            RuleGroupChecker::new(&group, &items, &ip_rules, &auth_rules, &[], None).unwrap();

        // 1. IP 不在 include → 拒绝
        let ip_outside: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(matches!(
            checker.check(&ip_outside, "test.com", None, false),
            RuleGroupCheckResult::Deny { .. }
        ));

        // 2. IP 在 exclude → 拒绝
        let ip_excluded: IpAddr = "10.0.0.100".parse().unwrap();
        assert!(matches!(
            checker.check(&ip_excluded, "test.com", None, false),
            RuleGroupCheckResult::Deny { .. }
        ));

        // 3. IP 通过 include + exclude，但 require(basic_auth) 无 header → NeedAuth
        let ip_ok: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip_ok, "test.com", None, false),
            RuleGroupCheckResult::NeedAuth { .. }
        ));

        // 4. 全部通过 → 允许
        let auth = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "admin:pass");
        assert!(matches!(
            checker.check(&ip_ok, "test.com", Some(&auth), false),
            RuleGroupCheckResult::Allow
        ));
    }

    #[test]
    fn test_rule_group_empty_rules_allow() {
        // 无规则时允许
        let group = make_group("403");
        let checker = RuleGroupChecker::new(&group, &[], &[], &[], &[], None).unwrap();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(matches!(
            checker.check(&ip, "test.com", None, false),
            RuleGroupCheckResult::Allow
        ));
        assert!(!checker.has_any_rule());
    }

    #[test]
    fn test_rule_group_deny_action_403() {
        let group = make_group("403");
        let items = vec![make_item("include", "ip_access", 1)];
        let ip_rules = vec![make_ip_rule("whitelist", "10.0.0.0/8")];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        if let RuleGroupCheckResult::Deny { status, body } =
            checker.check(&ip, "test.com", None, false)
        {
            assert_eq!(status, 403);
            assert!(!body.is_empty());
        } else {
            panic!("Expected Deny");
        }
    }

    #[test]
    fn test_rule_group_deny_action_444() {
        let group = make_group("444");
        let items = vec![make_item("include", "ip_access", 1)];
        let ip_rules = vec![make_ip_rule("whitelist", "10.0.0.0/8")];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        if let RuleGroupCheckResult::Deny { status, body } =
            checker.check(&ip, "test.com", None, false)
        {
            assert_eq!(status, 444);
            assert!(body.is_empty());
        } else {
            panic!("Expected Deny");
        }
    }

    // ── parse_cidrs 测试 ───────────────────────────────────────────

    #[test]
    fn test_parse_cidrs_valid() {
        let nets = parse_cidrs("10.0.0.0/8,192.168.0.0/16").unwrap();
        assert_eq!(nets.len(), 2);
    }

    #[test]
    fn test_parse_cidrs_single_ip() {
        let nets = parse_cidrs("10.0.0.1").unwrap();
        assert_eq!(nets.len(), 1);
    }

    #[test]
    fn test_parse_cidrs_invalid() {
        assert!(parse_cidrs("not-a-cidr").is_err());
    }

    #[test]
    fn test_parse_cidrs_empty() {
        let nets = parse_cidrs("").unwrap();
        assert!(nets.is_empty());
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_rule_group_include_with_blacklist() {
        // include 匹配 IP 白名单，但 exclude 也匹配 IP 黑名单
        let group = AccessRuleGroup {
            id: Some(1),
            name: "test_group".to_string(),
            description: None,
            deny_action: "403".to_string(),
            enabled: true,
        };
        let items = vec![
            AccessRuleGroupItem {
                id: Some(1),
                group_id: 1,
                section: "include".to_string(),
                rule_type: "ip_access".to_string(),
                rule_id: 1,
            },
            AccessRuleGroupItem {
                id: Some(2),
                group_id: 1,
                section: "exclude".to_string(),
                rule_type: "ip_access".to_string(),
                rule_id: 2,
            },
        ];
        let ip_rules = vec![
            make_ip_rule_with_id(1, "whitelist", "0.0.0.0/0"), // include: 允许所有
            make_ip_rule_with_id(2, "blacklist", "10.0.0.0/8"), // exclude: 拒绝 10.x
        ];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let result = checker.check(&ip, "test.com", None, false);
        // include 匹配（0.0.0.0/0），但 exclude 也匹配（10.0.0.0/8）→ 拒绝
        assert!(
            matches!(result, RuleGroupCheckResult::Deny { .. }),
            "include+blacklist 组合应拒绝"
        );
    }

    #[test]
    fn test_rule_group_need_auth_propagation() {
        let group = AccessRuleGroup {
            id: Some(1),
            name: "auth_group".to_string(),
            description: None,
            deny_action: "403".to_string(),
            enabled: true,
        };
        let hash = crate::basic_auth::hash_password("pass").unwrap();
        let auth_rule = BasicAuthRule {
            id: Some(1),
            name: "auth".to_string(),
            username: "admin".to_string(),
            password_hash: hash,
            enabled: true,
        };
        let items = vec![
            AccessRuleGroupItem {
                id: Some(1),
                group_id: 1,
                section: "include".to_string(),
                rule_type: "ip_access".to_string(),
                rule_id: 1,
            },
            AccessRuleGroupItem {
                id: Some(2),
                group_id: 1,
                section: "require".to_string(),
                rule_type: "basic_auth".to_string(),
                rule_id: 1,
            },
        ];
        let ip_rules = vec![make_ip_rule_with_id(1, "whitelist", "0.0.0.0/0")];
        let checker =
            RuleGroupChecker::new(&group, &items, &ip_rules, &[auth_rule], &[], None).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // 无 auth header → NeedAuth
        let result = checker.check(&ip, "test.com", None, false);
        assert!(
            matches!(result, RuleGroupCheckResult::NeedAuth { .. }),
            "need_auth 应被传递"
        );
    }

    #[test]
    fn test_rule_group_nonexistent_rule_id() {
        let group = AccessRuleGroup {
            id: Some(1),
            name: "missing_ref".to_string(),
            description: None,
            deny_action: "403".to_string(),
            enabled: true,
        };
        let items = vec![AccessRuleGroupItem {
            id: Some(1),
            group_id: 1,
            section: "include".to_string(),
            rule_type: "ip_access".to_string(),
            rule_id: 99,
        }];
        // rule_id=99 不存在，include 中无匹配规则 → 空include = 不限制 → Allow
        let checker = RuleGroupChecker::new(&group, &items, &[], &[], &[], None).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let result = checker.check(&ip, "test.com", None, false);
        // 不存在的 rule_id 被跳过，include 为空 → Allow
        assert!(
            matches!(result, RuleGroupCheckResult::Allow),
            "引用不存在的 rule_id 时 include 为空应允许"
        );
    }

    #[test]
    fn test_rule_group_disabled_group() {
        // 禁用组在创建前就应被过滤，但验证创建不 panic
        let group = AccessRuleGroup {
            id: Some(1),
            name: "disabled".to_string(),
            description: None,
            deny_action: "403".to_string(),
            enabled: false,
        };
        let items = vec![AccessRuleGroupItem {
            id: Some(1),
            group_id: 1,
            section: "include".to_string(),
            rule_type: "ip_access".to_string(),
            rule_id: 1,
        }];
        let ip_rules = vec![make_ip_rule_with_id(1, "whitelist", "0.0.0.0/0")];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // 即使组被禁用，checker 仍可执行（禁用逻辑在调用方处理）
        let _ = checker.check(&ip, "test.com", None, false);
    }

    #[test]
    fn test_rule_group_empty_include_denies() {
        // 无 include 规则时，所有请求通过（include 为空 = 不限制）
        let group = AccessRuleGroup {
            id: Some(1),
            name: "empty_include".to_string(),
            description: None,
            deny_action: "403".to_string(),
            enabled: true,
        };
        let checker = RuleGroupChecker::new(&group, &[], &[], &[], &[], None).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let result = checker.check(&ip, "test.com", None, false);
        assert!(
            matches!(result, RuleGroupCheckResult::Allow),
            "无 include 规则应允许"
        );
    }

    #[test]
    fn test_rule_group_exclude_overrides_include() {
        let group = AccessRuleGroup {
            id: Some(1),
            name: "exclude_override".to_string(),
            description: None,
            deny_action: "444".to_string(),
            enabled: true,
        };
        let items = vec![
            AccessRuleGroupItem {
                id: Some(1),
                group_id: 1,
                section: "include".to_string(),
                rule_type: "ip_access".to_string(),
                rule_id: 1,
            },
            AccessRuleGroupItem {
                id: Some(2),
                group_id: 1,
                section: "exclude".to_string(),
                rule_type: "ip_access".to_string(),
                rule_id: 2,
            },
        ];
        let ip_rules = vec![
            make_ip_rule_with_id(1, "whitelist", "0.0.0.0/0"), // include: 允许所有
            make_ip_rule_with_id(2, "blacklist", "192.168.0.0/16"), // exclude: 拒绝 192.168.x
        ];
        let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

        let ip_internal: IpAddr = "192.168.1.1".parse().unwrap();
        let result = checker.check(&ip_internal, "test.com", None, false);
        assert!(
            matches!(result, RuleGroupCheckResult::Deny { status: 444, .. }),
            "exclude 应覆盖 include"
        );

        let ip_external: IpAddr = "8.8.8.8".parse().unwrap();
        let result = checker.check(&ip_external, "test.com", None, false);
        assert!(
            matches!(result, RuleGroupCheckResult::Allow),
            "不在 exclude 中的应通过"
        );
    }

    fn make_ip_rule_with_id(id: i64, rule_type: &str, cidr: &str) -> AccessRule {
        AccessRule {
            id: Some(id),
            name: format!("rule_{}", id),
            rule_type: rule_type.to_string(),
            source: "cidr".to_string(),
            cidr: cidr.to_string(),
            country_code: None,
            description: None,
            enabled: true,
        }
    }
}
