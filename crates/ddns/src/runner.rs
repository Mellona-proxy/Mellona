use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::OnceLock;

use mellona_core::event_bus::EventBusRef;
use mellona_core::realip::is_private_ip;
use mellona_db::SqlitePool;
use mellona_db::dao::{ddns_tasks_dao, dns_providers_dao};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use url::Url;

/// 全局复用的 HTTP 客户端（内部有连接池，避免每次检测都创建新 Client）
static IP_DETECT_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn ip_detect_client() -> &'static reqwest::Client {
    IP_DETECT_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .no_proxy()
            .build()
            .expect("创建 HTTP 客户端失败")
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DdnsDomainEntry {
    pub host: String,
    pub domain: String,
}

pub fn start_ddns_task(pool: SqlitePool, event_bus: EventBusRef, cancel: CancellationToken) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));

        // Netlink 监听：按需启停
        let mut netlink_rx: Option<
            tokio::sync::mpsc::Receiver<crate::netlink_monitor::IpChangeEvent>,
        > = None;
        let mut netlink_cancel: Option<CancellationToken> = None;

        loop {
            // 检查是否需要启停 Netlink 监听
            let need_netlink = has_interface_ddns_tasks(&pool).await;
            match (need_netlink, netlink_rx.is_some()) {
                (true, false) => {
                    // 需要启动
                    let nl_cancel = CancellationToken::new();
                    let rx = crate::netlink_monitor::start_netlink_monitor(nl_cancel.clone());
                    netlink_rx = Some(rx);
                    netlink_cancel = Some(nl_cancel);
                    tracing::info!("检测到 interface 类型 DDNS 任务，已启动 Netlink IP 变化监听");
                }
                (false, true) => {
                    // 需要停止
                    if let Some(nc) = netlink_cancel.take() {
                        nc.cancel();
                    }
                    netlink_rx = None;
                    tracing::info!("无 interface 类型 DDNS 任务，已停止 Netlink IP 变化监听");
                }
                _ => {}
            }

            tokio::select! {
                _ = interval.tick() => {
                    run_ddns_check(&pool, &event_bus).await;
                }
                Some(event) = async {
                    match &mut netlink_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    // Netlink 检测到 IP 变化，立即触发 interface 类型任务
                    tracing::info!(
                        ifindex = event.interface_index,
                        family = event.family,
                        "Netlink IP 变化事件，触发 DDNS 检查"
                    );
                    run_ddns_check_for_interface(&pool, &event_bus, event).await;
                }
                _ = cancel.cancelled() => {
                    tracing::debug!("DDNS 任务收到停机信号");
                    if let Some(nc) = netlink_cancel {
                        nc.cancel();
                    }
                    break;
                }
            }
        }
    });
    tracing::debug!("DDNS 自动更新任务已启动");
}

/// 检查是否有启用的 interface 类型 DDNS 任务
async fn has_interface_ddns_tasks(pool: &SqlitePool) -> bool {
    match ddns_tasks_dao::list_enabled(pool).await {
        Ok(tasks) => tasks
            .iter()
            .any(|t| t.ip_source == "interface" && t.enabled),
        Err(_) => false,
    }
}

/// Netlink IP 变化事件触发时，只检查 interface 类型的 DDNS 任务
async fn run_ddns_check_for_interface(
    pool: &SqlitePool,
    event_bus: &EventBusRef,
    event: crate::netlink_monitor::IpChangeEvent,
) {
    let tasks = match ddns_tasks_dao::list_enabled(pool).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "DDNS: 获取任务列表失败");
            return;
        }
    };

    let want_ipv4 = event.family == 4;
    let want_ipv6 = event.family == 6;

    for task in tasks {
        // 只处理 interface 类型且 IP 版本匹配的任务
        if task.ip_source != "interface" {
            continue;
        }
        let task_wants_ipv4 = task.record_type == "A";
        let task_wants_ipv6 = task.record_type == "AAAA";
        if (want_ipv4 && !task_wants_ipv4) || (want_ipv6 && !task_wants_ipv6) {
            continue;
        }

        // 如果任务指定了网卡名称，需要检查是否匹配
        // ip_detect_url 在 interface 模式下存储的是网卡名称
        if !task.ip_detect_url.is_empty() {
            // 尝试通过接口索引获取网卡名称进行匹配
            if let Ok(iface_name) = get_interface_name_by_index(event.interface_index) {
                if task.ip_detect_url != iface_name {
                    continue;
                }
            }
            // 如果无法获取网卡名称，仍然触发检查（宁可多检查一次）
        }

        tracing::info!(
            task_id = task.id,
            task_name = %task.name,
            "Netlink 事件触发 DDNS 任务检查"
        );
        if let Err(e) = check_and_update_task(pool, event_bus, &task).await {
            tracing::warn!(task_id = task.id, error = %e, "DDNS 任务执行失败");
            if let Err(db_err) = ddns_tasks_dao::update_last_check(
                pool,
                task.id,
                &task.last_ip,
                &format!("失败: {}", e),
            )
            .await
            {
                tracing::debug!(task_id = task.id, error = %db_err, "DDNS 任务状态更新失败");
            }
        }
    }
}

/// 通过接口索引获取网卡名称
fn get_interface_name_by_index(index: u32) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CStr;
        let mut buf = [0u8; libc::IFNAMSIZ];
        let result = unsafe { libc::if_indextoname(index, buf.as_mut_ptr() as *mut _) };
        if result.is_null() {
            return Err(format!("接口索引 {} 对应的网卡不存在", index));
        }
        let name = unsafe { CStr::from_ptr(result) }
            .to_string_lossy()
            .into_owned();
        Ok(name)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = index;
        Err("非 Linux 平台不支持通过索引获取网卡名称".to_string())
    }
}

async fn run_ddns_check(pool: &SqlitePool, event_bus: &EventBusRef) {
    let tasks = match ddns_tasks_dao::list_enabled(pool).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "DDNS: 获取任务列表失败");
            return;
        }
    };

    for task in tasks {
        if let Err(e) = check_and_update_task(pool, event_bus, &task).await {
            tracing::warn!(task_id = task.id, error = %e, "DDNS 任务执行失败");
            if let Err(db_err) = ddns_tasks_dao::update_last_check(
                pool,
                task.id,
                &task.last_ip,
                &format!("失败: {}", e),
            )
            .await
            {
                tracing::debug!(task_id = task.id, error = %db_err, "DDNS 任务状态更新失败");
            }
        }
    }
}

async fn check_and_update_task(
    pool: &SqlitePool,
    event_bus: &EventBusRef,
    task: &ddns_tasks_dao::DdnsTask,
) -> Result<(), String> {
    let now = chrono::Utc::now();
    let last_check = if task.last_check_at.is_empty() {
        chrono::DateTime::UNIX_EPOCH
    } else {
        // SQLite datetime('now') 格式: "2024-01-01 12:00:00" 或 "2024-01-01T12:00:00Z"
        // 优先尝试 RFC3339（含时区），回退到 NaiveDateTime（无时区，视为 UTC）
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&task.last_check_at) {
            dt.with_timezone(&chrono::Utc)
        } else if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(
            &task.last_check_at.replace(' ', "T"),
            "%Y-%m-%dT%H:%M:%S",
        ) {
            chrono::DateTime::from_naive_utc_and_offset(naive, chrono::Utc)
        } else {
            tracing::warn!(last_check_at = %task.last_check_at, "无法解析 last_check_at，回退到 UNIX_EPOCH");
            chrono::DateTime::UNIX_EPOCH
        }
    };

    let elapsed = (now - last_check).num_seconds();
    if elapsed < task.check_interval as i64 {
        return Ok(());
    }

    let current_ip = detect_ip(
        &task.ip_source,
        &task.ip_detect_url,
        &task.manual_ip,
        &task.record_type,
    )
    .await?;

    if current_ip.is_empty() {
        if let Err(e) = ddns_tasks_dao::update_last_check(
            pool,
            task.id,
            &task.last_ip,
            "未检测到 IP，请手动指定",
        )
        .await
        {
            tracing::debug!(task_id = task.id, error = %e, "DDNS 任务状态更新失败");
        }
        return Ok(());
    }

    if current_ip == task.last_ip && !task.last_ip.is_empty() {
        if let Err(e) =
            ddns_tasks_dao::update_last_check(pool, task.id, &current_ip, "无变化").await
        {
            tracing::debug!(task_id = task.id, error = %e, "DDNS 任务状态更新失败");
        }
        return Ok(());
    }

    // IP 变更通知（与 ddns_update 分开，方便用户单独订阅）
    if !task.last_ip.is_empty() {
        event_bus.emit(mellona_core::Event::new(
            "ddns_ip_change",
            &task.name,
            &format!("{} -> {}", task.last_ip, current_ip),
        ));
    }

    let credentials = dns_providers_dao::get_decrypted_credentials(pool, task.dns_provider_id)
        .await
        .map_err(|e| format!("获取 DNS Provider 凭证失败: {}", e))?
        .ok_or_else(|| "DNS Provider 不存在或已禁用".to_string())?;

    let provider_info = dns_providers_dao::get_by_id(pool, task.dns_provider_id)
        .await
        .map_err(|e| format!("获取 DNS Provider 失败: {}", e))?
        .ok_or_else(|| "DNS Provider 不存在".to_string())?;

    let dns_provider = mellona_core::create_provider(&provider_info.provider, &credentials)?;

    let domain_entries: Vec<DdnsDomainEntry> = serde_json::from_str(&task.domains)
        .map_err(|e| format!("域名列表 JSON 解析失败: {}", e))?;

    let mut updated = 0;
    let mut errors = Vec::new();

    for entry in &domain_entries {
        let fqdn = mellona_core::join_fqdn(&entry.host, &entry.domain);
        match dns_provider
            .set_record(
                &entry.host,
                &entry.domain,
                &task.record_type,
                &current_ip,
                task.ttl,
            )
            .await
        {
            Ok(_) => {
                updated += 1;
                tracing::debug!(task_id = task.id, fqdn = %fqdn, ip = %current_ip, "DDNS 记录已更新");
            }
            Err(e) => {
                errors.push(format!("{}: {}", fqdn, e));
                tracing::warn!(task_id = task.id, fqdn = %fqdn, error = %e, "DDNS 更新失败");
            }
        }
    }

    let result = if errors.is_empty() {
        format!("成功更新 {} 个域名", updated)
    } else {
        format!(
            "更新 {} 个, 失败 {} 个: {}",
            updated,
            errors.len(),
            errors.join("; ")
        )
    };

    if let Err(e) = ddns_tasks_dao::update_last_result(pool, task.id, &current_ip, &result).await {
        tracing::debug!(task_id = task.id, error = %e, "DDNS 任务结果更新失败");
    }

    event_bus.emit(mellona_core::Event::new(
        "ddns_update",
        &task.name,
        &format!("ip={}", current_ip),
    ));

    Ok(())
}

async fn detect_ip(
    ip_source: &str,
    ip_detect_url: &str,
    manual_ip: &str,
    record_type: &str,
) -> Result<String, String> {
    match ip_source {
        "manual" => {
            if manual_ip.is_empty() {
                return Err("手动 IP 模式但未设置 IP 地址".to_string());
            }
            validate_ip(manual_ip, record_type)?;
            Ok(manual_ip.to_string())
        }
        "interface" => detect_interface_ip(ip_detect_url, record_type),
        _ => {
            if ip_detect_url.is_empty() {
                return Err("自动检测模式但未设置 IP 检测 URL".to_string());
            }

            validate_ip_detect_url(ip_detect_url).await?;

            let client = ip_detect_client();

            let resp = client
                .get(ip_detect_url)
                .send()
                .await
                .map_err(|e| format!("IP 检测请求失败: {}", e))?;

            let body = resp
                .text()
                .await
                .map_err(|e| format!("IP 检测响应读取失败: {}", e))?;

            let ip_str = body.trim();

            let ip = IpAddr::from_str(ip_str)
                .map_err(|e| format!("IP 检测返回无效地址 '{}': {}", ip_str, e))?;

            if is_private_ip(&ip) {
                tracing::warn!(ip = %ip, "auto 模式检测到内网 IP，仍将使用");
            }

            validate_ip(&ip.to_string(), record_type)?;

            Ok(ip.to_string())
        }
    }
}

fn detect_interface_ip(interface_name: &str, record_type: &str) -> Result<String, String> {
    let want_ipv4 = record_type == "A";
    let addr_family = if want_ipv4 { "IPv4" } else { "IPv6" };

    let mut candidates = collect_interface_ips(interface_name, want_ipv4)?;

    if !want_ipv4
        && candidates.is_empty()
        && let Ok(extra) = read_proc_net_if_inet6(interface_name)
    {
        candidates.extend(extra);
    }

    if !interface_name.is_empty() && candidates.is_empty() {
        return Err(format!(
            "网卡 '{}' 上无 {} 地址",
            interface_name, addr_family
        ));
    }

    if candidates.is_empty() {
        return Err(format!("系统无 {} 地址", addr_family));
    }

    let public: Vec<_> = candidates
        .iter()
        .filter(|(_, ip)| !is_private_ip(ip))
        .collect();
    if let Some((name, ip)) = public.first() {
        tracing::debug!(interface = name, ip = %ip, "interface 模式检测到公网 {} 地址", addr_family);
        return Ok(ip.to_string());
    }

    if let Some((name, ip)) = candidates.first() {
        tracing::warn!(interface = name, ip = %ip, "interface 模式仅检测到内网 {} 地址", addr_family);
        return Ok(ip.to_string());
    }

    Err(format!("系统无 {} 地址", addr_family))
}

fn collect_interface_ips(
    interface_name: &str,
    want_ipv4: bool,
) -> Result<Vec<(String, IpAddr)>, String> {
    let interfaces =
        local_ip_address::list_afinet_netifas().map_err(|e| format!("获取网卡列表失败: {}", e))?;

    Ok(interfaces
        .iter()
        .filter(|(name, ip)| {
            let name_match = interface_name.is_empty() || name == interface_name;
            let type_match = want_ipv4 == ip.is_ipv4();
            name_match && type_match
        })
        .map(|(name, ip)| (name.clone(), *ip))
        .collect())
}

fn read_proc_net_if_inet6(interface_name: &str) -> Result<Vec<(String, IpAddr)>, String> {
    let content = std::fs::read_to_string("/proc/net/if_inet6")
        .map_err(|e| format!("读取 /proc/net/if_inet6 失败: {}", e))?;

    let mut result = Vec::new();

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }

        let addr_hex = parts[0];
        let ifname = parts[5];

        if !interface_name.is_empty() && ifname != interface_name {
            continue;
        }

        if addr_hex.len() != 32 {
            continue;
        }

        let segments: Vec<String> = (0..8)
            .map(|i| {
                let raw = u16::from_str_radix(&addr_hex[i * 4..(i + 1) * 4], 16).unwrap_or(0);
                format!("{:x}", raw)
            })
            .collect();

        let addr_str = segments.join(":");

        if let Ok(ip) = addr_str.parse::<Ipv6Addr>()
            && !ip.is_loopback()
            && ip.segments()[0] != 0xfe80
        {
            result.push((ifname.to_string(), IpAddr::V6(ip)));
        }
    }

    Ok(result)
}

pub fn validate_ip(ip_str: &str, record_type: &str) -> Result<(), String> {
    let ip = IpAddr::from_str(ip_str).map_err(|e| format!("无效 IP 地址 '{}': {}", ip_str, e))?;

    match record_type {
        "A" if !ip.is_ipv4() => {
            return Err(format!("A 记录需要 IPv4 地址，但得到: {}", ip));
        }
        "AAAA" if !ip.is_ipv6() => {
            return Err(format!("AAAA 记录需要 IPv6 地址，但得到: {}", ip));
        }
        _ => {}
    }

    Ok(())
}

pub async fn validate_ip_detect_url(url_str: &str) -> Result<(), String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("IP 检测 URL 格式无效: {}", e))?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "IP 检测 URL 仅支持 http/https 协议，当前: {}",
            scheme
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "IP 检测 URL 缺少主机名".to_string())?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Err("IP 检测 URL 不允许指向回环地址".to_string());
        }
        if is_private_ip(&ip) {
            return Err(format!("IP 检测 URL 不允许指向内网地址: {}", ip));
        }
    } else {
        let port = parsed.port().unwrap_or(80);
        let lookup = format!("{}:{}", host, port);
        let addrs = tokio::net::lookup_host(&lookup)
            .await
            .map_err(|e| format!("IP 检测 URL 主机名 DNS 解析失败 '{}': {}", host, e))?;

        for addr in addrs {
            let ip = addr.ip();
            if ip.is_loopback() {
                return Err(format!("IP 检测 URL 解析到回环地址: {} -> {}", host, ip));
            }
            if is_private_ip(&ip) {
                return Err(format!("IP 检测 URL 解析到内网地址: {} -> {}", host, ip));
            }
        }
    }

    Ok(())
}

pub async fn run_task_manually(
    pool: &SqlitePool,
    event_bus: &EventBusRef,
    task_id: i64,
) -> Result<(), String> {
    let task = ddns_tasks_dao::get_by_id(pool, task_id)
        .await
        .map_err(|e| format!("获取任务失败: {}", e))?
        .ok_or_else(|| "DDNS 任务不存在".to_string())?;

    if !task.enabled {
        tracing::debug!(task_id = task.id, task_name = %task.name, "手动触发已禁用的 DDNS 任务");
    }

    check_and_update_task(pool, event_bus, &task).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedIp {
    pub ip: String,
    pub interface: String,
    pub is_public: bool,
}

pub fn detect_interface_ips(
    record_type: &str,
    interface_name: &str,
) -> Result<Vec<DetectedIp>, String> {
    let want_ipv4 = record_type == "A";

    let mut candidates = collect_interface_ips(interface_name, want_ipv4)?;

    if !want_ipv4
        && candidates.is_empty()
        && let Ok(extra) = read_proc_net_if_inet6(interface_name)
    {
        candidates.extend(extra);
    }

    let mut results: Vec<DetectedIp> = candidates
        .iter()
        .map(|(name, ip)| DetectedIp {
            ip: ip.to_string(),
            interface: name.clone(),
            is_public: !is_private_ip(ip),
        })
        .collect();

    results.sort_by(|a, b| b.is_public.cmp(&a.is_public));

    Ok(results)
}

pub async fn detect_auto_ip(ip_detect_url: &str, record_type: &str) -> Result<DetectedIp, String> {
    if ip_detect_url.is_empty() {
        return Err("未设置 IP 检测 URL".to_string());
    }

    validate_ip_detect_url(ip_detect_url).await?;

    let client = ip_detect_client();

    let resp = client
        .get(ip_detect_url)
        .send()
        .await
        .map_err(|e| format!("IP 检测请求失败: {}", e))?;

    let body = resp
        .text()
        .await
        .map_err(|e| format!("IP 检测响应读取失败: {}", e))?;

    let ip_str = body.trim();

    let ip =
        IpAddr::from_str(ip_str).map_err(|e| format!("IP 检测返回无效地址 '{}': {}", ip_str, e))?;

    validate_ip(&ip.to_string(), record_type)?;

    Ok(DetectedIp {
        ip: ip.to_string(),
        interface: String::new(),
        is_public: !is_private_ip(&ip),
    })
}
