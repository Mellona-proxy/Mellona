use criterion::{Criterion, black_box, criterion_group, criterion_main};
use mellona_core::basic_auth::{BasicAuthChecker, BasicAuthRule, hash_password};

fn bench_basic_auth_no_cache(c: &mut Criterion) {
    let hash = hash_password("testpassword").unwrap();
    let rules = vec![BasicAuthRule {
        id: Some(1),
        name: "admin".to_string(),
        username: "admin".to_string(),
        password_hash: hash,
        enabled: true,
    }];
    let checker = BasicAuthChecker::new(&rules);

    // 每次用不同的 domain 模拟无缓存命中
    let mut group = c.benchmark_group("basic_auth/no_cache");
    group.sample_size(20); // bcrypt 慢，减少采样数
    group.bench_function("bcrypt_verify", |b| {
        let mut i = 0u64;
        b.iter(|| {
            let domain = format!("test{}.com", i % 1000);
            checker.check(
                black_box(&domain),
                black_box("admin"),
                black_box("testpassword"),
            );
            i += 1;
        })
    });
    group.finish();
}

fn bench_basic_auth_with_cache(c: &mut Criterion) {
    let hash = hash_password("testpassword").unwrap();
    let rules = vec![BasicAuthRule {
        id: Some(1),
        name: "admin".to_string(),
        username: "admin".to_string(),
        password_hash: hash,
        enabled: true,
    }];
    let checker = BasicAuthChecker::new(&rules);

    // 预热缓存
    checker.check("cached.com", "admin", "testpassword");

    c.bench_function("basic_auth/cache_hit", |b| {
        b.iter(|| {
            checker.check(
                black_box("cached.com"),
                black_box("admin"),
                black_box("testpassword"),
            )
        })
    });
}

fn bench_hash_password(c: &mut Criterion) {
    let mut group = c.benchmark_group("basic_auth/hash_password");
    group.sample_size(10);
    group.bench_function("bcrypt_default_cost", |b| {
        b.iter(|| hash_password(black_box("testpassword")))
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_basic_auth_no_cache,
    bench_basic_auth_with_cache,
    bench_hash_password
);
criterion_main!(benches);
