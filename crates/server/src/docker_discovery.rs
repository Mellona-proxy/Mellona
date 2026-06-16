use bollard::Docker;
use bollard::container::ListContainersOptions;
use bollard::models::{ContainerSummary, EventMessage, NetworkSettings};
use bollard::system::EventsOptions;
use futures_util::stream::TryStreamExt;
use mellona_core::SharedState;
use mellona_core::types::RouteEntry;
use mellona_db::SqlitePool;
use mellona_db::dao::routes_dao;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const LABEL_ENABLE: &str = "mellona.enable";
const LABEL_DOMAIN: &str = "mellona.domain";
const LABEL_PORT: &str = "mellona.port";
const LABEL_SCHEME: &str = "mellona.scheme";
const LABEL_SSL: &str = "mellona.ssl";
const LABEL_GRPC: &str = "mellona.grpc";
const LABEL_LB_POLICY: &str = "mellona.lb_policy";
const LABEL_FORCE_HTTPS: &str = "mellona.force_https";
const LABEL_HSTS: &str = "mellona.hsts";
const LABEL_SSL_VERIFY: &str = "mellona.ssl_verify";

/// 从 labels + IP + container_id 构建 Docker 路由条目（统一入口，消除重复代码）
fn build_docker_route_entry(
    domain: String,
    container_ip: &str,
    container_id: String,
    labels: &HashMap<String, String>,
) -> RouteEntry {
    let port_str = labels.get(LABEL_PORT).map(|v| v.as_str()).unwrap_or("80");
    let port: u16 = port_str.parse().unwrap_or(80);
    let scheme = labels
        .get(LABEL_SCHEME)
        .map(|v| v.as_str())
        .unwrap_or("http");
    let upstream = format!("{}://{}:{}", scheme, container_ip, port);

    RouteEntry {
        domain: domain.clone(),
        route_type: "proxy".to_string(),
        upstream,
        forward_scheme: None,
        forward_domain: None,
        redirect_status_code: 301,
        preserve_path: false,
        custom_content: None,
        custom_content_type: "inline".to_string(),
        custom_headers: None,
        url_rewrite_pattern: None,
        url_rewrite_replacement: None,
        conditional_header_name: None,
        conditional_header_value: None,
        ssl_enabled: labels.get(LABEL_SSL).map(|v| v == "true").unwrap_or(false),
        force_https: labels
            .get(LABEL_FORCE_HTTPS)
            .map(|v| v == "true")
            .unwrap_or(false),
        hsts: labels.get(LABEL_HSTS).map(|v| v == "true").unwrap_or(false),
        hsts_subdomains: false,
        hsts_preload: false,
        cache_assets: false,
        cache_ttl_seconds: 0,
        cache_path_prefixes: vec![],
        min_http_version: "1.1".to_string(),
        cert_path: None,
        key_path: None,
        ssl_cert_id: None,
        ssl_verify: labels
            .get(LABEL_SSL_VERIFY)
            .map(|v| v != "false")
            .unwrap_or(true),
        enable_x_content_type_options: true,
        enable_x_frame_options: true,
        enable_referrer_policy: true,
        lb_policy: labels
            .get(LABEL_LB_POLICY)
            .cloned()
            .unwrap_or_else(|| "random".to_string()),
        lb_weights: String::new(),
        enabled: true,
        health_webhook_url: None,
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
        grpc_enabled: labels.get(LABEL_GRPC).map(|v| v == "true").unwrap_or(false),
        canary_enabled: false,
        canary_target_index: 0,
        canary_start_percent: 5,
        canary_end_percent: 100,
        canary_duration_secs: 600,
        canary_status: "idle".to_string(),
        canary_error_threshold_percent: 5,
        canary_min_requests: 3,
        source: "docker".to_string(),
        docker_container_id: Some(container_id),
        locations: vec![],
        custom_status_code: 0,
    }
}

/// 验证 labels 是否包含必要的 mellona 标签，返回解析后的 domain
fn parse_mellona_labels(labels: &HashMap<String, String>) -> Option<String> {
    if labels.get(LABEL_ENABLE).map(|v| v.as_str()) != Some("true") {
        return None;
    }
    let domain = labels.get(LABEL_DOMAIN)?.clone();
    if domain.is_empty() {
        return None;
    }
    Some(domain)
}

/// 从 ContainerSummary（list_containers 返回）解析路由
fn parse_container_route(container: &ContainerSummary) -> Option<(String, RouteEntry)> {
    let labels = container.labels.as_ref()?;
    let domain = parse_mellona_labels(labels)?;
    let container_ip = extract_container_ip(container);
    let container_id = container.id.clone().unwrap_or_default();
    let entry = build_docker_route_entry(domain.clone(), &container_ip, container_id, labels);
    Some((domain, entry))
}

/// 从 inspect 返回的 NetworkSettings 中提取 IP 地址
fn extract_ip_from_network_settings(network_settings: &Option<NetworkSettings>) -> String {
    if let Some(ns) = network_settings
        && let Some(networks) = &ns.networks
    {
        // 优先找 mellona 网络
        if let Some(net) = networks.get("mellona")
            && let Some(ip) = &net.ip_address
            && !ip.is_empty()
        {
            return ip.clone();
        }
        // 其次找第一个非 none/host 网络
        for (name, net) in networks {
            if name == "none" || name == "host" {
                continue;
            }
            if let Some(ip) = &net.ip_address
                && !ip.is_empty()
            {
                return ip.clone();
            }
        }
    }
    "127.0.0.1".to_string()
}

/// 从 ContainerSummary 的网络设置中提取 IP 地址
fn extract_container_ip(container: &ContainerSummary) -> String {
    // 优先使用 mellona 网络的 IP，其次使用第一个非 host 网络的 IP
    if let Some(networks) = &container.network_settings
        && let Some(networks_map) = &networks.networks
    {
        // 优先找 mellona 网络
        if let Some(net) = networks_map.get("mellona")
            && let Some(ip) = &net.ip_address
            && !ip.is_empty()
        {
            return ip.clone();
        }
        // 其次找第一个非 none/host 网络
        for (name, net) in networks_map {
            if name == "none" || name == "host" {
                continue;
            }
            if let Some(ip) = &net.ip_address
                && !ip.is_empty()
            {
                return ip.clone();
            }
        }
    }

    // 回退：使用容器名称作为 hostname（Docker 网络内 DNS 解析）
    container
        .names
        .as_ref()
        .and_then(|names| names.first())
        .map(|name| name.trim_start_matches('/').to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// 启动 Docker 自动发现服务
pub async fn start_docker_discovery(
    shared: Arc<SharedState>,
    pool: SqlitePool,
    cancel: CancellationToken,
) {
    // 检查 Docker socket 是否可用
    let docker = match Docker::connect_with_unix_defaults() {
        Ok(d) => d,
        Err(e) => {
            tracing::debug!(error = %e, "Docker socket 不可用，自动发现功能未启动");
            return;
        }
    };

    // 验证连接
    match docker.ping().await {
        Ok(_) => tracing::info!("Docker 自动发现服务已启动"),
        Err(e) => {
            tracing::warn!(error = %e, "Docker 连接验证失败，自动发现功能未启动");
            return;
        }
    }

    // 启动时扫描已有容器（全量同步，处理重启后 IP 变化）
    if let Err(e) = sync_existing_containers(&docker, &shared, &pool).await {
        tracing::warn!(error = %e, "扫描已有容器失败");
    }

    // 监听 Docker 事件
    let filters = HashMap::from([
        ("type".to_string(), vec!["container".to_string()]),
        (
            "event".to_string(),
            vec!["start".to_string(), "die".to_string()],
        ),
    ]);
    let mut event_stream = docker.events(Some(EventsOptions::<String> {
        since: None,
        until: None,
        filters: filters.clone(),
    }));

    loop {
        tokio::select! {
            event = event_stream.try_next() => {
                match event {
                    Ok(Some(event)) => {
                        handle_docker_event(&docker, &event, &shared, &pool).await;
                    }
                    Ok(None) | Err(_) => {
                        tracing::warn!("Docker 事件流中断，5秒后重连并全量同步...");
                        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                        // 重连后全量同步，避免丢失事件窗口
                        if let Err(e) = sync_existing_containers(&docker, &shared, &pool).await {
                            tracing::warn!("重连后全量同步失败: {}", e);
                        }
                        event_stream = docker.events(Some(EventsOptions::<String> {
                            since: None,
                            until: None,
                            filters: filters.clone(),
                        }));
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::debug!("Docker 自动发现服务停止");
                return;
            }
        }
    }
}

/// 全量同步：扫描运行中容器，创建新路由并更新已有 Docker 路由的 upstream（处理重启后 IP 变化）
async fn sync_existing_containers(
    docker: &Docker,
    shared: &Arc<SharedState>,
    pool: &SqlitePool,
) -> Result<(), String> {
    let containers = docker
        .list_containers(Some(ListContainersOptions {
            all: false,
            filters: HashMap::from([
                ("label".to_string(), vec![LABEL_ENABLE.to_string()]),
                ("status".to_string(), vec!["running".to_string()]),
            ]),
            ..Default::default()
        }))
        .await
        .map_err(|e| e.to_string())?;

    let mut created = 0u32;
    let mut updated = 0u32;

    for container in &containers {
        if let Some((domain, entry)) = parse_container_route(container) {
            if let Some(existing) = shared.routes.get(&domain) {
                let existing_val = existing.value();
                // 只更新 source=docker 且 upstream 变化的路由（处理重启后 IP 变化）
                if existing_val.source == "docker" && existing_val.upstream != entry.upstream {
                    drop(existing);
                    match routes_dao::update(pool, &domain, &entry).await {
                        Ok(_) => {
                            shared.routes.insert(domain.clone(), entry);
                            updated += 1;
                            tracing::debug!(domain = %domain, "Docker 自动发现：upstream 已更新");
                        }
                        Err(e) => {
                            tracing::warn!(domain = %domain, error = %e, "Docker 自动发现更新路由失败");
                        }
                    }
                }
                // source=manual/declarative 或 upstream 未变，跳过
                continue;
            }

            // 域名不存在，创建新路由
            match routes_dao::insert(pool, &entry).await {
                Ok(_) => {
                    tracing::info!(
                        domain = %domain,
                        upstream = %entry.upstream,
                        "Docker 自动发现：创建路由"
                    );
                    shared.routes.insert(domain, entry);
                    created += 1;
                }
                Err(e) => {
                    tracing::warn!(domain = %domain, error = %e, "Docker 自动发现路由写入数据库失败");
                }
            }
        }
    }

    tracing::debug!(created, updated, "Docker 自动发现：全量同步完成");
    Ok(())
}

/// 处理 Docker 事件
async fn handle_docker_event(
    docker: &Docker,
    event: &EventMessage,
    shared: &Arc<SharedState>,
    pool: &SqlitePool,
) {
    let action = match &event.action {
        Some(a) => a.as_str(),
        None => return,
    };

    let container_id = match &event.actor {
        Some(actor) => match &actor.id {
            Some(id) => id.clone(),
            None => return,
        },
        None => return,
    };

    match action {
        "start" => {
            // 容器启动，inspect 获取详细信息
            let container = match docker.inspect_container(&container_id, None).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(container_id = %container_id, "容器检查失败: {}", e);
                    return;
                }
            };

            // 从 inspect 结果提取 labels
            let labels = match container.config.as_ref().and_then(|c| c.labels.clone()) {
                Some(l) => l,
                None => return,
            };

            let domain = match parse_mellona_labels(&labels) {
                Some(d) => d,
                None => return,
            };

            // 获取容器 IP（inspect 返回 NetworkSettings）
            let container_ip = extract_ip_from_network_settings(&container.network_settings);
            let entry = build_docker_route_entry(
                domain.clone(),
                &container_ip,
                container_id.clone(),
                &labels,
            );

            // 检查域名是否已存在
            if let Some(existing) = shared.routes.get(&domain) {
                let existing_val = existing.value();
                if existing_val.source == "docker" && existing_val.upstream != entry.upstream {
                    // Docker 路由 upstream 变化，更新
                    drop(existing);
                    match routes_dao::update(pool, &domain, &entry).await {
                        Ok(_) => {
                            shared.routes.insert(domain.clone(), entry);
                            tracing::debug!(
                                domain = %domain,
                                container_id = %container_id,
                                "Docker 自动发现：容器重启，upstream 已更新"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(domain = %domain, error = %e, "Docker 自动发现更新路由失败");
                        }
                    }
                }
                // 其他情况（手动/声明式路由，或 upstream 未变）跳过
                return;
            }

            // 域名不存在，创建新路由
            match routes_dao::insert(pool, &entry).await {
                Ok(_) => {
                    shared.routes.insert(domain.clone(), entry);
                    tracing::info!(
                        domain = %domain,
                        container_id = %container_id,
                        "Docker 自动发现：容器启动，创建路由"
                    );
                }
                Err(e) => {
                    tracing::warn!(domain = %domain, error = %e, "Docker 自动发现路由写入数据库失败");
                }
            }
        }
        "die" => {
            // 容器停止，删除关联的 Docker 路由 + 清理熔断器条目
            match routes_dao::delete_by_docker_container_id(pool, &container_id).await {
                Ok(domains) => {
                    for domain in &domains {
                        // 清理熔断器：删除以 "{domain}|" 为前缀的所有条目
                        shared
                            .circuit_breakers
                            .retain(|key, _| !key.starts_with(&format!("{}|", domain)));
                        shared.routes.remove(domain);
                        tracing::debug!(
                            domain = %domain,
                            container_id = %container_id,
                            "Docker 自动发现：容器停止，删除路由及熔断器"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(container_id = %container_id, error = %e, "Docker 自动发现删除路由失败");
                }
            }
        }
        _ => {}
    }
}
