use mellona_core::CoreError;
use mellona_core::types::RouteEntry;
use sqlx::SqlitePool;

#[derive(sqlx::FromRow)]
struct RouteRow {
    domain: String,
    route_type: String,
    upstream: String,
    forward_scheme: Option<String>,
    forward_domain: Option<String>,
    redirect_status_code: i64,
    preserve_path: i64,
    custom_content: Option<String>,
    custom_content_type: String,
    custom_status_code: i64,
    custom_headers: Option<String>,
    url_rewrite_pattern: Option<String>,
    url_rewrite_replacement: Option<String>,
    conditional_header_name: Option<String>,
    conditional_header_value: Option<String>,
    ssl_enabled: i64,
    force_https: i64,
    hsts: i64,
    hsts_subdomains: i64,
    hsts_preload: i64,
    cache_assets: i64,
    min_http_version: String,
    cert_path: Option<String>,
    key_path: Option<String>,
    ssl_verify: i64,
    enable_x_content_type_options: i64,
    enable_x_frame_options: i64,
    enable_referrer_policy: i64,
    lb_policy: String,
    lb_weights: String,
    enabled: i64,
    health_webhook_url: Option<String>,
    cache_ttl_seconds: i64,
    cache_path_prefixes: String,
    ssl_cert_id: Option<i64>,
    circuit_breaker_enabled: i64,
    cb_window_secs: i64,
    cb_failure_percent: i64,
    cb_min_requests: i64,
    cb_recovery_secs: i64,
    slow_start_secs: i64,
    slow_start_start_percent: i64,
    slow_start_failure_percent: i64,
    slow_start_min_probes: i64,
    upstream_timeout_secs: i64,
    multi_backend: i64,
    grpc_enabled: i64,
    canary_enabled: i64,
    canary_target_index: i64,
    canary_start_percent: i64,
    canary_end_percent: i64,
    canary_duration_secs: i64,
    canary_status: String,
    canary_error_threshold_percent: i64,
    canary_min_requests: i64,
    source: String,
    docker_container_id: Option<String>,
}

impl From<RouteRow> for RouteEntry {
    fn from(r: RouteRow) -> Self {
        Self {
            domain: r.domain,
            route_type: r.route_type,
            upstream: r.upstream,
            forward_scheme: r.forward_scheme,
            forward_domain: r.forward_domain,
            redirect_status_code: r.redirect_status_code as u16,
            preserve_path: r.preserve_path != 0,
            custom_content: r.custom_content,
            custom_content_type: r.custom_content_type,
            custom_status_code: r.custom_status_code as u16,
            custom_headers: r.custom_headers,
            url_rewrite_pattern: r.url_rewrite_pattern,
            url_rewrite_replacement: r.url_rewrite_replacement,
            conditional_header_name: r.conditional_header_name,
            conditional_header_value: r.conditional_header_value,
            ssl_enabled: r.ssl_enabled != 0,
            force_https: r.force_https != 0,
            hsts: r.hsts != 0,
            hsts_subdomains: r.hsts_subdomains != 0,
            hsts_preload: r.hsts_preload != 0,
            cache_assets: r.cache_assets != 0,
            min_http_version: r.min_http_version,
            cert_path: r.cert_path,
            key_path: r.key_path,
            ssl_verify: r.ssl_verify != 0,
            enable_x_content_type_options: r.enable_x_content_type_options != 0,
            enable_x_frame_options: r.enable_x_frame_options != 0,
            enable_referrer_policy: r.enable_referrer_policy != 0,
            lb_policy: r.lb_policy,
            lb_weights: r.lb_weights,
            enabled: r.enabled != 0,
            health_webhook_url: r.health_webhook_url,
            cache_ttl_seconds: r.cache_ttl_seconds as u32,
            cache_path_prefixes: serde_json::from_str(&r.cache_path_prefixes).unwrap_or_default(),
            ssl_cert_id: r.ssl_cert_id,
            circuit_breaker_enabled: r.circuit_breaker_enabled != 0,
            cb_window_secs: r.cb_window_secs as u32,
            cb_failure_percent: r.cb_failure_percent as u32,
            cb_min_requests: r.cb_min_requests as u32,
            cb_recovery_secs: r.cb_recovery_secs as u64,
            slow_start_secs: r.slow_start_secs as u64,
            slow_start_start_percent: r.slow_start_start_percent as u32,
            slow_start_failure_percent: r.slow_start_failure_percent as u32,
            slow_start_min_probes: r.slow_start_min_probes as u32,
            upstream_timeout_secs: r.upstream_timeout_secs as u32,
            multi_backend: r.multi_backend != 0,
            grpc_enabled: r.grpc_enabled != 0,
            canary_enabled: r.canary_enabled != 0,
            canary_target_index: r.canary_target_index as u32,
            canary_start_percent: r.canary_start_percent as u32,
            canary_end_percent: r.canary_end_percent as u32,
            canary_duration_secs: r.canary_duration_secs as u64,
            canary_status: r.canary_status,
            canary_error_threshold_percent: r.canary_error_threshold_percent as u32,
            canary_min_requests: r.canary_min_requests as u32,
            source: r.source,
            docker_container_id: r.docker_container_id,
            locations: vec![],
        }
    }
}

const SELECT_COLS: &str = "SELECT domain, route_type, upstream, forward_scheme, forward_domain, \
         redirect_status_code, preserve_path, custom_content, custom_content_type, custom_status_code, custom_headers, \
         url_rewrite_pattern, url_rewrite_replacement, conditional_header_name, \
         conditional_header_value, ssl_enabled, force_https, hsts, hsts_subdomains, \
         hsts_preload, cache_assets, min_http_version, cert_path, key_path, ssl_verify, \
         enable_x_content_type_options, enable_x_frame_options, enable_referrer_policy, \
         lb_policy, lb_weights, enabled, health_webhook_url, cache_ttl_seconds, cache_path_prefixes, \
         ssl_cert_id, circuit_breaker_enabled, cb_window_secs, cb_failure_percent, cb_min_requests, \
         cb_recovery_secs, slow_start_secs, slow_start_start_percent, slow_start_failure_percent, slow_start_min_probes, \
         upstream_timeout_secs, multi_backend, grpc_enabled, \
         canary_enabled, canary_target_index, canary_start_percent, canary_end_percent, canary_duration_secs, canary_status, \
         canary_error_threshold_percent, canary_min_requests, source, docker_container_id \
         FROM routes";

pub async fn list_all(pool: &SqlitePool) -> Result<Vec<RouteEntry>, CoreError> {
    let rows = sqlx::query_as::<_, RouteRow>(SELECT_COLS)
        .fetch_all(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    let mut routes: Vec<RouteEntry> = rows.into_iter().map(RouteEntry::from).collect();

    // 批量加载所有域名的 Location 规则
    let location_map = crate::dao::location_rules_dao::list_all_grouped(pool).await?;
    for route in &mut routes {
        route.locations = location_map.get(&route.domain).cloned().unwrap_or_default();
    }

    Ok(routes)
}

pub async fn insert(pool: &SqlitePool, entry: &RouteEntry) -> Result<(), CoreError> {
    let cache_path_prefixes_json =
        serde_json::to_string(&entry.cache_path_prefixes).unwrap_or_else(|_| "[]".to_string());
    sqlx::query(
        "INSERT INTO routes (domain, route_type, upstream, forward_scheme, forward_domain, \
         redirect_status_code, preserve_path, custom_content, custom_content_type, custom_status_code, custom_headers, \
         url_rewrite_pattern, url_rewrite_replacement, conditional_header_name, \
         conditional_header_value, ssl_enabled, force_https, hsts, hsts_subdomains, \
         hsts_preload, cache_assets, min_http_version, cert_path, key_path, ssl_verify, \
         enable_x_content_type_options, enable_x_frame_options, enable_referrer_policy, \
         lb_policy, lb_weights, enabled, health_webhook_url, cache_ttl_seconds, cache_path_prefixes, \
         ssl_cert_id, circuit_breaker_enabled, cb_window_secs, cb_failure_percent, cb_min_requests, \
         cb_recovery_secs, slow_start_secs, slow_start_start_percent, slow_start_failure_percent, slow_start_min_probes, \
         upstream_timeout_secs, multi_backend, grpc_enabled, \
         canary_enabled, canary_target_index, canary_start_percent, canary_end_percent, canary_duration_secs, canary_status, \
         canary_error_threshold_percent, canary_min_requests, source, docker_container_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57)",
    )
    .bind(&entry.domain)
    .bind(&entry.route_type)
    .bind(&entry.upstream)
    .bind(&entry.forward_scheme)
    .bind(&entry.forward_domain)
    .bind(entry.redirect_status_code as i64)
    .bind(entry.preserve_path as i64)
    .bind(&entry.custom_content)
    .bind(&entry.custom_content_type)
    .bind(entry.custom_status_code as i64)
    .bind(&entry.custom_headers)
    .bind(&entry.url_rewrite_pattern)
    .bind(&entry.url_rewrite_replacement)
    .bind(&entry.conditional_header_name)
    .bind(&entry.conditional_header_value)
    .bind(entry.ssl_enabled as i64)
    .bind(entry.force_https as i64)
    .bind(entry.hsts as i64)
    .bind(entry.hsts_subdomains as i64)
    .bind(entry.hsts_preload as i64)
    .bind(entry.cache_assets as i64)
    .bind(&entry.min_http_version)
    .bind(&entry.cert_path)
    .bind(&entry.key_path)
    .bind(entry.ssl_verify as i64)
    .bind(entry.enable_x_content_type_options as i64)
    .bind(entry.enable_x_frame_options as i64)
    .bind(entry.enable_referrer_policy as i64)
    .bind(&entry.lb_policy)
    .bind(&entry.lb_weights)
    .bind(entry.enabled as i64)
    .bind(&entry.health_webhook_url)
    .bind(entry.cache_ttl_seconds as i64)
    .bind(&cache_path_prefixes_json)
    .bind(entry.ssl_cert_id)
    .bind(entry.circuit_breaker_enabled as i64)
    .bind(entry.cb_window_secs as i64)
    .bind(entry.cb_failure_percent as i64)
    .bind(entry.cb_min_requests as i64)
    .bind(entry.cb_recovery_secs as i64)
    .bind(entry.slow_start_secs as i64)
    .bind(entry.slow_start_start_percent as i64)
    .bind(entry.slow_start_failure_percent as i64)
    .bind(entry.slow_start_min_probes as i64)
    .bind(entry.upstream_timeout_secs as i64)
    .bind(entry.multi_backend as i64)
    .bind(entry.grpc_enabled as i64)
    .bind(entry.canary_enabled as i64)
    .bind(entry.canary_target_index as i64)
    .bind(entry.canary_start_percent as i64)
    .bind(entry.canary_end_percent as i64)
    .bind(entry.canary_duration_secs as i64)
    .bind(&entry.canary_status)
    .bind(entry.canary_error_threshold_percent as i64)
    .bind(entry.canary_min_requests as i64)
    .bind(&entry.source)
    .bind(&entry.docker_container_id)
    .execute(pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.code().is_some_and(|c| c == "2067" || c == "1555") => {
            CoreError::Conflict(format!("域名已存在: {}", entry.domain))
        }
        _ => CoreError::Database(e.to_string()),
    })?;

    Ok(())
}
pub async fn update(pool: &SqlitePool, domain: &str, entry: &RouteEntry) -> Result<(), CoreError> {
    let cache_path_prefixes_json =
        serde_json::to_string(&entry.cache_path_prefixes).unwrap_or_else(|_| "[]".to_string());
    let result = sqlx::query(
        "UPDATE routes SET route_type=?2, upstream=?3, forward_scheme=?4, forward_domain=?5, \
         redirect_status_code=?6, preserve_path=?7, custom_content=?8, custom_content_type=?9, custom_status_code=?10, custom_headers=?11, \
         url_rewrite_pattern=?12, url_rewrite_replacement=?13, conditional_header_name=?14, \
         conditional_header_value=?15, ssl_enabled=?16, force_https=?17, hsts=?18, \
         hsts_subdomains=?19, hsts_preload=?20, cache_assets=?21, min_http_version=?22, \
         cert_path=?23, key_path=?24, ssl_verify=?25, \
         enable_x_content_type_options=?26, enable_x_frame_options=?27, enable_referrer_policy=?28, \
         lb_policy=?29, lb_weights=?30, enabled=?31, health_webhook_url=?32, \
         cache_ttl_seconds=?33, cache_path_prefixes=?34, ssl_cert_id=?35, \
         circuit_breaker_enabled=?36, cb_window_secs=?37, cb_failure_percent=?38, cb_min_requests=?39, \
         cb_recovery_secs=?40, slow_start_secs=?41, slow_start_start_percent=?42, slow_start_failure_percent=?43, slow_start_min_probes=?44, \
         upstream_timeout_secs=?45, multi_backend=?46, \
         grpc_enabled=?47, canary_enabled=?48, canary_target_index=?49, canary_start_percent=?50, \
         canary_end_percent=?51, canary_duration_secs=?52, canary_status=?53, \
         canary_error_threshold_percent=?54, canary_min_requests=?55, source=?56, docker_container_id=?57, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') \
         WHERE domain=?1",
    )
    .bind(domain)
    .bind(&entry.route_type)
    .bind(&entry.upstream)
    .bind(&entry.forward_scheme)
    .bind(&entry.forward_domain)
    .bind(entry.redirect_status_code as i64)
    .bind(entry.preserve_path as i64)
    .bind(&entry.custom_content)
    .bind(&entry.custom_content_type)
    .bind(entry.custom_status_code as i64)
    .bind(&entry.custom_headers)
    .bind(&entry.url_rewrite_pattern)
    .bind(&entry.url_rewrite_replacement)
    .bind(&entry.conditional_header_name)
    .bind(&entry.conditional_header_value)
    .bind(entry.ssl_enabled as i64)
    .bind(entry.force_https as i64)
    .bind(entry.hsts as i64)
    .bind(entry.hsts_subdomains as i64)
    .bind(entry.hsts_preload as i64)
    .bind(entry.cache_assets as i64)
    .bind(&entry.min_http_version)
    .bind(&entry.cert_path)
    .bind(&entry.key_path)
    .bind(entry.ssl_verify as i64)
    .bind(entry.enable_x_content_type_options as i64)
    .bind(entry.enable_x_frame_options as i64)
    .bind(entry.enable_referrer_policy as i64)
    .bind(&entry.lb_policy)
    .bind(&entry.lb_weights)
    .bind(entry.enabled as i64)
    .bind(&entry.health_webhook_url)
    .bind(entry.cache_ttl_seconds as i64)
    .bind(&cache_path_prefixes_json)
    .bind(entry.ssl_cert_id)
    .bind(entry.circuit_breaker_enabled as i64)
    .bind(entry.cb_window_secs as i64)
    .bind(entry.cb_failure_percent as i64)
    .bind(entry.cb_min_requests as i64)
    .bind(entry.cb_recovery_secs as i64)
    .bind(entry.slow_start_secs as i64)
    .bind(entry.slow_start_start_percent as i64)
    .bind(entry.slow_start_failure_percent as i64)
    .bind(entry.slow_start_min_probes as i64)
    .bind(entry.upstream_timeout_secs as i64)
    .bind(entry.multi_backend as i64)
    .bind(entry.grpc_enabled as i64)
    .bind(entry.canary_enabled as i64)
    .bind(entry.canary_target_index as i64)
    .bind(entry.canary_start_percent as i64)
    .bind(entry.canary_end_percent as i64)
    .bind(entry.canary_duration_secs as i64)
    .bind(&entry.canary_status)
    .bind(entry.canary_error_threshold_percent as i64)
    .bind(entry.canary_min_requests as i64)
    .bind(&entry.source)
    .bind(&entry.docker_container_id)
    .execute(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("域名不存在: {}", domain)));
    }

    Ok(())
}

pub async fn delete(pool: &SqlitePool, domain: &str) -> Result<(), CoreError> {
    let result = sqlx::query("DELETE FROM routes WHERE domain = ?1")
        .bind(domain)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(CoreError::NotFound(format!("域名不存在: {}", domain)));
    }

    Ok(())
}

/// 按 Docker 容器 ID 删除路由（容器停止时调用）
pub async fn delete_by_docker_container_id(
    pool: &SqlitePool,
    container_id: &str,
) -> Result<Vec<String>, CoreError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT domain FROM routes WHERE docker_container_id = ?1 AND source = 'docker'",
    )
    .bind(container_id)
    .fetch_all(pool)
    .await
    .map_err(|e| CoreError::Database(e.to_string()))?;

    let domains: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();

    sqlx::query("DELETE FROM routes WHERE docker_container_id = ?1 AND source = 'docker'")
        .bind(container_id)
        .execute(pool)
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;

    Ok(domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mellona_core::types::RouteEntry;

    async fn setup_db() -> SqlitePool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect("sqlite::memory:")
            .await
            .expect("创建内存数据库失败");
        crate::migration::run(&pool).await.expect("迁移失败");
        pool
    }

    fn test_route(domain: &str) -> RouteEntry {
        RouteEntry {
            domain: domain.to_string(),
            route_type: "proxy".to_string(),
            upstream: "http://127.0.0.1:8080".to_string(),
            forward_scheme: Some("http".to_string()),
            forward_domain: None,
            redirect_status_code: 301,
            preserve_path: true,
            custom_content: None,
            custom_content_type: "text/html".to_string(),
            custom_headers: None,
            url_rewrite_pattern: None,
            url_rewrite_replacement: None,
            conditional_header_name: None,
            conditional_header_value: None,
            ssl_enabled: false,
            force_https: false,
            hsts: false,
            hsts_subdomains: false,
            hsts_preload: false,
            cache_assets: false,
            min_http_version: "1.1".to_string(),
            cert_path: None,
            key_path: None,
            ssl_verify: false,
            enable_x_content_type_options: false,
            enable_x_frame_options: false,
            enable_referrer_policy: false,
            lb_policy: "random".to_string(),
            lb_weights: String::new(),
            enabled: true,
            health_webhook_url: None,
            cache_ttl_seconds: 0,
            cache_path_prefixes: vec![],
            ssl_cert_id: None,
            circuit_breaker_enabled: true,
            cb_window_secs: 30,
            cb_failure_percent: 50,
            cb_min_requests: 5,
            cb_recovery_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 10,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
            upstream_timeout_secs: 0,
            multi_backend: false,
            grpc_enabled: false,
            canary_enabled: false,
            canary_target_index: 0,
            canary_start_percent: 5,
            canary_end_percent: 100,
            canary_duration_secs: 600,
            canary_status: "idle".to_string(),
            canary_error_threshold_percent: 5,
            canary_min_requests: 3,
            source: "manual".to_string(),
            docker_container_id: None,
            locations: vec![],
            custom_status_code: 0,
        }
    }

    #[tokio::test]
    async fn test_insert_and_list() {
        let pool = setup_db().await;
        let route = test_route("test.example.com");
        insert(&pool, &route).await.unwrap();

        let routes = list_all(&pool).await.unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].domain, "test.example.com");
    }

    #[tokio::test]
    async fn test_insert_duplicate_domain() {
        let pool = setup_db().await;
        let route = test_route("dup.example.com");
        insert(&pool, &route).await.unwrap();
        let result = insert(&pool, &route).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_update() {
        let pool = setup_db().await;
        let route = test_route("update.example.com");
        insert(&pool, &route).await.unwrap();

        let mut updated = route.clone();
        updated.upstream = "http://127.0.0.1:9090".to_string();
        updated.health_webhook_url = Some("https://webhook.example.com".to_string());
        update(&pool, "update.example.com", &updated).await.unwrap();

        let routes = list_all(&pool).await.unwrap();
        assert_eq!(routes[0].upstream, "http://127.0.0.1:9090");
        assert_eq!(
            routes[0].health_webhook_url,
            Some("https://webhook.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn test_update_nonexistent() {
        let pool = setup_db().await;
        let route = test_route("noexist.example.com");
        let result = update(&pool, "noexist.example.com", &route).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete() {
        let pool = setup_db().await;
        insert(&pool, &test_route("del.example.com")).await.unwrap();
        delete(&pool, "del.example.com").await.unwrap();
        let routes = list_all(&pool).await.unwrap();
        assert!(routes.is_empty());
    }

    #[tokio::test]
    async fn test_delete_nonexistent() {
        let pool = setup_db().await;
        let result = delete(&pool, "noexist.example.com").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_health_webhook_url_persist() {
        let pool = setup_db().await;
        let mut route = test_route("webhook.example.com");
        route.health_webhook_url = Some("https://notify.example.com/health".to_string());
        insert(&pool, &route).await.unwrap();

        let routes = list_all(&pool).await.unwrap();
        assert_eq!(
            routes[0].health_webhook_url,
            Some("https://notify.example.com/health".to_string())
        );
    }

    #[tokio::test]
    async fn test_multiple_routes() {
        let pool = setup_db().await;
        for i in 1..=5 {
            let mut route = test_route(&format!("{}.example.com", i));
            route.lb_policy = "round_robin".to_string();
            route.lb_weights = "3,1".to_string();
            insert(&pool, &route).await.unwrap();
        }
        let routes = list_all(&pool).await.unwrap();
        assert_eq!(routes.len(), 5);
    }
}
