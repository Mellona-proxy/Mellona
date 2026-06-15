use criterion::{Criterion, black_box, criterion_group, criterion_main};
use mellona_core::acl::{
    AccessChecker, AccessDenyAction, AccessMode, CidrMatcher, IpAccessMatcher,
};
use std::net::IpAddr;

fn bench_cidr_matcher_small(c: &mut Criterion) {
    let matcher = CidrMatcher::new(&[
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ])
    .unwrap();
    let ip: IpAddr = "10.1.2.3".parse().unwrap();

    c.bench_function("cidr_matcher/small_3_rules_match", |b| {
        b.iter(|| matcher.matches(black_box(&ip)))
    });
}

fn bench_cidr_matcher_large(c: &mut Criterion) {
    // 模拟 100 条 CIDR 规则
    let cidrs: Vec<String> = (0..100).map(|i| format!("10.{}.0.0/16", i)).collect();
    let matcher = CidrMatcher::new(&cidrs).unwrap();
    let ip_match: IpAddr = "10.50.1.2".parse().unwrap();
    let ip_no_match: IpAddr = "172.16.1.2".parse().unwrap();

    c.bench_function("cidr_matcher/large_100_rules_match", |b| {
        b.iter(|| matcher.matches(black_box(&ip_match)))
    });
    c.bench_function("cidr_matcher/large_100_rules_no_match", |b| {
        b.iter(|| matcher.matches(black_box(&ip_no_match)))
    });
}

fn bench_access_checker_whitelist(c: &mut Criterion) {
    let wl = CidrMatcher::new(&[
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ])
    .unwrap();
    let checker = AccessChecker::new(
        AccessMode::Whitelist,
        AccessDenyAction::Forbidden,
        Some(Box::new(wl)),
        None,
    );
    let ip_allow: IpAddr = "10.1.2.3".parse().unwrap();
    let ip_deny: IpAddr = "8.8.8.8".parse().unwrap();

    c.bench_function("access_checker/whitelist_allow", |b| {
        b.iter(|| checker.check(black_box(&ip_allow)))
    });
    c.bench_function("access_checker/whitelist_deny", |b| {
        b.iter(|| checker.check(black_box(&ip_deny)))
    });
}

fn bench_access_checker_blacklist(c: &mut Criterion) {
    let bl = CidrMatcher::new(&["10.0.0.0/8".to_string()]).unwrap();
    let checker = AccessChecker::new(
        AccessMode::Blacklist,
        AccessDenyAction::Close,
        None,
        Some(Box::new(bl)),
    );
    let ip_deny: IpAddr = "10.1.2.3".parse().unwrap();
    let ip_allow: IpAddr = "8.8.8.8".parse().unwrap();

    c.bench_function("access_checker/blacklist_deny", |b| {
        b.iter(|| checker.check(black_box(&ip_deny)))
    });
    c.bench_function("access_checker/blacklist_allow", |b| {
        b.iter(|| checker.check(black_box(&ip_allow)))
    });
}

fn bench_cidr_matcher_ipv6(c: &mut Criterion) {
    let matcher = CidrMatcher::new(&[
        "2001:db8::/32".to_string(),
        "fe80::/10".to_string(),
        "::1/128".to_string(),
    ])
    .unwrap();
    let ip_v6_match: IpAddr = "2001:db8::1".parse().unwrap();
    let ip_v6_no_match: IpAddr = "2001:db9::1".parse().unwrap();

    c.bench_function("cidr_matcher/ipv6_match", |b| {
        b.iter(|| matcher.matches(black_box(&ip_v6_match)))
    });
    c.bench_function("cidr_matcher/ipv6_no_match", |b| {
        b.iter(|| matcher.matches(black_box(&ip_v6_no_match)))
    });
}

criterion_group!(
    benches,
    bench_cidr_matcher_small,
    bench_cidr_matcher_large,
    bench_access_checker_whitelist,
    bench_access_checker_blacklist,
    bench_cidr_matcher_ipv6,
);
criterion_main!(benches);
