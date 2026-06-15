use criterion::{Criterion, black_box, criterion_group, criterion_main};
use mellona_core::rate_limit::{RateLimitRule, RateLimiter};

fn bench_rate_limit_allow(c: &mut Criterion) {
    let rules = vec![RateLimitRule {
        id: Some(1),
        name: "ip_limit".to_string(),
        scope: "ip".to_string(),
        requests_per_minute: 6000,
        burst: 100,
        enabled: true,
    }];
    let limiter = RateLimiter::new(&rules);

    c.bench_function("rate_limit/ip_allow_high_rpm", |b| {
        b.iter(|| limiter.check(black_box("10.0.0.1")))
    });
}

fn bench_rate_limit_limited(c: &mut Criterion) {
    let rules = vec![RateLimitRule {
        id: Some(1),
        name: "ip_limit".to_string(),
        scope: "ip".to_string(),
        requests_per_minute: 1,
        burst: 1,
        enabled: true,
    }];
    let limiter = RateLimiter::new(&rules);

    // 先消耗令牌
    limiter.check("10.0.0.1");

    c.bench_function("rate_limit/ip_limited", |b| {
        b.iter(|| limiter.check(black_box("10.0.0.1")))
    });
}

fn bench_rate_limit_multiple_rules(c: &mut Criterion) {
    let rules = vec![
        RateLimitRule {
            id: Some(1),
            name: "ip_limit".to_string(),
            scope: "ip".to_string(),
            requests_per_minute: 6000,
            burst: 100,
            enabled: true,
        },
        RateLimitRule {
            id: Some(2),
            name: "domain_limit".to_string(),
            scope: "domain".to_string(),
            requests_per_minute: 3000,
            burst: 50,
            enabled: true,
        },
    ];
    let limiter = RateLimiter::new(&rules);

    c.bench_function("rate_limit/multi_rules_allow", |b| {
        b.iter(|| limiter.check(black_box("10.0.0.1")))
    });
}

fn bench_rate_limit_many_ips(c: &mut Criterion) {
    let rules = vec![RateLimitRule {
        id: Some(1),
        name: "ip_limit".to_string(),
        scope: "ip".to_string(),
        requests_per_minute: 6000,
        burst: 100,
        enabled: true,
    }];
    let limiter = RateLimiter::new(&rules);

    c.bench_function("rate_limit/many_distinct_ips", |b| {
        let mut i = 0u64;
        b.iter(|| {
            let ip = format!("10.0.{}.{}", (i / 256) % 256, i % 256);
            limiter.check(black_box(&ip));
            i += 1;
        })
    });
}

criterion_group!(
    benches,
    bench_rate_limit_allow,
    bench_rate_limit_limited,
    bench_rate_limit_multiple_rules,
    bench_rate_limit_many_ips,
);
criterion_main!(benches);
