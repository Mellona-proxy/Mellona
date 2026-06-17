#![allow(clippy::collapsible_if)]
#![allow(clippy::manual_is_multiple_of)]
#![allow(clippy::manual_checked_ops)]

pub mod acl;
pub mod basic_auth;
pub mod cache;
pub mod config;
pub mod credential;
pub mod crypto;
pub mod error;
pub mod event_bus;
pub mod load_balance;
pub mod notification;
pub mod path_util;
pub mod rand_util;
pub mod rate_limit;
pub mod realip;
pub mod rule_group;
pub mod state;
pub mod traits;
pub mod types;

use std::net::IpAddr;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_HASH: &str = env!("GIT_HASH");
pub const BUILD_DATE: &str = env!("BUILD_DATE");

pub fn version_string() -> String {
    format!("{}-{}-{}", VERSION, BUILD_DATE, GIT_HASH)
}

pub use acl::{
    AccessCheckResult, AccessChecker, AccessDenyAction, AccessMode, AccessRule, CidrMatcher,
    IpAccessMatcher, build_access_checker, normalize_cidr, validate_cidr,
};
pub use basic_auth::{BasicAuthChecker, BasicAuthResult, BasicAuthRule, hash_password};
pub use config::AppConfig;
pub use credential::EncryptedCredential;
pub use error::CoreError;
pub use event_bus::{Event, EventBus, EventBusRef};
pub use load_balance::LoadBalancer;
pub use load_balance::{
    CircuitBreaker, CircuitBreakerRouteConfig, CircuitBreakerStatus, CircuitBreakerTable,
    CircuitBreakerTransition, get_all_breaker_states, get_or_create_breaker,
    report_upstream_result,
};
pub use rate_limit::{RateLimitResult, RateLimitRule, RateLimitScope, RateLimiter};
pub use realip::{TrustedProxies, extract_real_ip, is_internal_ip, is_private_ip};
pub use rule_group::{
    AccessRuleGroup, AccessRuleGroupItem, RouteAclRule, RouteRuleGroup, RuleGroupCheckResult,
    RuleGroupChecker, SingleRuleChecker,
};
pub use state::{
    DomainAclRulesTable, DomainRuleGroupsTable, LocationAclCheckersTable, MetricsSnapshot,
    MmdbReader, MmdbState, ProxyMetrics, RouteStats, RouteStatsSnapshot, RouteStatsTable,
    RuleGroupCheckerTable, SharedState,
};
pub use traits::DnsProvider;
pub use traits::create_provider;
pub use traits::join_fqdn;
pub use types::CertEntry;
pub use types::DomainQuery;

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return IpAddr::V4(v4);
    }
    ip
}
