use criterion::{Criterion, black_box, criterion_group, criterion_main};
use mellona_core::acl::AccessRule;
use mellona_core::basic_auth::BasicAuthRule;
use mellona_core::rule_group::{AccessRuleGroup, AccessRuleGroupItem, RuleGroupChecker};
use std::net::IpAddr;

fn make_ip_rule(id: i64, name: &str, rule_type: &str, cidr: &str) -> AccessRule {
    AccessRule {
        id: Some(id),
        name: name.to_string(),
        rule_type: rule_type.to_string(),
        source: "manual".to_string(),
        cidr: cidr.to_string(),
        country_code: None,
        description: None,
        enabled: true,
    }
}

fn make_group_item(id: i64, group_id: i64, section: &str, rule_id: i64) -> AccessRuleGroupItem {
    AccessRuleGroupItem {
        id: Some(id),
        group_id,
        section: section.to_string(),
        rule_type: "ip_access".to_string(),
        rule_id,
    }
}

fn bench_rule_group_ip_only(c: &mut Criterion) {
    let group = AccessRuleGroup {
        id: Some(1),
        name: "bench_group".to_string(),
        description: None,
        deny_action: "403".to_string(),
        enabled: true,
    };
    let ip_rules = vec![
        make_ip_rule(1, "allow_internal", "whitelist", "10.0.0.0/8"),
        make_ip_rule(2, "deny_bad", "blacklist", "10.0.0.100/32"),
    ];
    let items = vec![
        make_group_item(1, 1, "include", 1),
        make_group_item(2, 1, "exclude", 2),
    ];
    let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &[], &[], None).unwrap();

    let ip_match: IpAddr = "10.1.2.3".parse().unwrap();
    let ip_excluded: IpAddr = "10.0.0.100".parse().unwrap();
    let ip_no_match: IpAddr = "8.8.8.8".parse().unwrap();

    c.bench_function("rule_group/ip_include_exclude_allow", |b| {
        b.iter(|| checker.check(black_box(&ip_match), black_box("test.com"), None, false))
    });
    c.bench_function("rule_group/ip_include_exclude_excluded", |b| {
        b.iter(|| checker.check(black_box(&ip_excluded), black_box("test.com"), None, false))
    });
    c.bench_function("rule_group/ip_include_exclude_no_match", |b| {
        b.iter(|| checker.check(black_box(&ip_no_match), black_box("test.com"), None, false))
    });
}

fn bench_rule_group_complex(c: &mut Criterion) {
    // include(10.0.0.0/8) + exclude(10.0.0.100/32) + basic_auth
    let group = AccessRuleGroup {
        id: Some(1),
        name: "complex_group".to_string(),
        description: None,
        deny_action: "403".to_string(),
        enabled: true,
    };
    let ip_rules = vec![
        make_ip_rule(1, "allow_internal", "whitelist", "10.0.0.0/8"),
        make_ip_rule(2, "deny_bad", "blacklist", "10.0.0.100/32"),
    ];
    let hash = mellona_core::basic_auth::hash_password("pass").unwrap();
    let auth_rules = vec![BasicAuthRule {
        id: Some(3),
        name: "admin".to_string(),
        username: "admin".to_string(),
        password_hash: hash,
        enabled: true,
    }];
    let items = vec![
        make_group_item(1, 1, "include", 1),
        make_group_item(2, 1, "exclude", 2),
        make_group_item(3, 1, "require", 3),
    ];
    let checker = RuleGroupChecker::new(&group, &items, &ip_rules, &auth_rules, &[], None).unwrap();

    let ip: IpAddr = "10.1.2.3".parse().unwrap();
    let auth = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "admin:pass");

    c.bench_function("rule_group/complex_with_auth", |b| {
        b.iter(|| {
            checker.check(
                black_box(&ip),
                black_box("test.com"),
                Some(black_box(&auth)),
                false,
            )
        })
    });
}

criterion_group!(benches, bench_rule_group_ip_only, bench_rule_group_complex);
criterion_main!(benches);
