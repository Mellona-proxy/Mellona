use async_trait::async_trait;
use mellona_core::Event;
use mellona_core::SharedState;
use mellona_core::normalize_ip;
use mellona_core::realip::{TrustedProxies, extract_real_ip};
use mellona_core::rule_group::RuleGroupCheckResult;
use mellona_core::types::LocationRule;
use mellona_core::types::RouteEntry;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use std::collections::HashMap;
use std::sync::Arc;

/// 判断 Pingora 错误是否为超时类型（连接超时/读超时/写超时）
/// 超时通常意味着后端慢而非宕机，不应触发熔断
fn is_timeout_error(error: &pingora::Error) -> bool {
    matches!(
        error.etype(),
        pingora::ErrorType::ConnectTimedout
            | pingora::ErrorType::ReadTimedout
            | pingora::ErrorType::WriteTimedout
            | pingora::ErrorType::TLSHandshakeTimedout
    )
}

fn guess_content_type(path: &str) -> &'static str {
    if path.ends_with(".html") || path.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript"
    } else if path.ends_with(".xml") {
        "application/xml"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}

async fn read_local_file(path: &str) -> Option<(bytes::Bytes, &'static str)> {
    let content_type = guess_content_type(path);
    let p = path.to_string();
    let result = tokio::task::spawn_blocking(move || {
        if mellona_core::path_util::validate_resolved_file_path(&p).is_err() {
            tracing::warn!(path = %p, "文件路径解析后不在允许目录内，拒绝读取");
            return None;
        }
        std::fs::read(&p).ok()
    })
    .await;
    match result {
        Ok(Some(data)) => Some((bytes::Bytes::from(data), content_type)),
        _ => None,
    }
}

pub struct MellonaProxyLogic {
    pub shared: Arc<SharedState>,
    pub is_https: bool,
    pub db_pool: Option<Arc<sqlx::SqlitePool>>,
    /// 正则表达式缓存，避免每次请求重新编译
    pub(crate) regex_cache: std::sync::RwLock<HashMap<String, regex::Regex>>,
}

fn extract_host(session: &Session) -> String {
    session
        .req_header()
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(""))
        .filter(|h| !h.is_empty())
        .or_else(|| session.req_header().uri.host())
        .unwrap_or("")
        .to_string()
}

fn find_route(shared: &SharedState, host: &str) -> Option<RouteEntry> {
    shared.routes.get(host).map(|r| r.value().clone())
}

fn parse_upstream(upstream: &str) -> (String, bool, String) {
    if upstream.starts_with("https://") {
        let rest = upstream
            .trim_start_matches("https://")
            .trim_end_matches('/');
        let sni = extract_host_from_addr(rest);
        (rest.to_string(), true, sni)
    } else if upstream.starts_with("http://") {
        let rest = upstream.trim_start_matches("http://").trim_end_matches('/');
        (rest.to_string(), false, String::new())
    } else {
        (upstream.to_string(), false, String::new())
    }
}

fn extract_host_from_addr(addr: &str) -> String {
    if addr.starts_with('[')
        && let Some(bracket_end) = addr.find(']')
    {
        return addr[1..bracket_end].to_string();
    }
    addr.split(':').next().unwrap_or(addr).to_string()
}

fn build_hsts_value(route: &RouteEntry) -> String {
    let mut v = "max-age=31536000".to_string();
    if route.hsts_subdomains {
        v.push_str("; includeSubDomains");
    }
    if route.hsts_preload {
        v.push_str("; preload");
    }
    v
}

/// 根据 route 配置为 http::response::Builder 添加安全响应头（HSTS + X-Content-Type-Options + X-Frame-Options + Referrer-Policy）
fn apply_route_security_headers(
    mut builder: http::response::Builder,
    route: &RouteEntry,
    is_https: bool,
) -> http::response::Builder {
    if is_https && route.hsts {
        builder = builder.header("Strict-Transport-Security", build_hsts_value(route));
    }
    if route.enable_x_content_type_options {
        builder = builder.header("X-Content-Type-Options", "nosniff");
    }
    if route.enable_x_frame_options {
        builder = builder.header("X-Frame-Options", "DENY");
    }
    if route.enable_referrer_policy {
        builder = builder.header("Referrer-Policy", "strict-origin-when-cross-origin");
    }
    builder
}

/// 为 http::response::Builder 无条件添加安全响应头（用于 default_site 等无 route 配置的场景）
fn apply_default_security_headers(builder: http::response::Builder) -> http::response::Builder {
    builder
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Referrer-Policy", "strict-origin-when-cross-origin")
}

/// 根据 route 配置为 pingora ResponseHeader 添加安全响应头
fn apply_route_security_headers_to_response(
    resp: &mut ResponseHeader,
    route: &RouteEntry,
    is_https: bool,
) -> pingora::Result<()> {
    if is_https && route.hsts {
        resp.insert_header("Strict-Transport-Security", build_hsts_value(route))?;
    }
    if route.enable_x_content_type_options {
        resp.insert_header("X-Content-Type-Options", "nosniff")?;
    }
    if route.enable_x_frame_options {
        resp.insert_header("X-Frame-Options", "DENY")?;
    }
    if route.enable_referrer_policy {
        resp.insert_header("Referrer-Policy", "strict-origin-when-cross-origin")?;
    }
    Ok(())
}

async fn handle_check_result(
    session: &mut Session,
    result: RuleGroupCheckResult,
) -> pingora::Result<bool> {
    match result {
        RuleGroupCheckResult::Allow => Ok(false),
        RuleGroupCheckResult::Deny { status, body } => {
            if status == 444 {
                // 直接切断 TCP 连接，不返回任何 HTTP 响应
                // 与 nginx 444 行为一致：客户端看到 connection reset
                session.shutdown().await;
            } else {
                let header = http::Response::builder()
                    .status(status)
                    .header("Content-Type", "application/json")
                    .header("Content-Length", body.len().to_string())
                    .body(())
                    .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), false)
                    .await?;
                session
                    .write_response_body(Some(bytes::Bytes::from(body.clone())), true)
                    .await?;
            }
            Ok(true)
        }
        RuleGroupCheckResult::NeedAuth { realm } => {
            let body = r#"{"error":"authentication required"}"#;
            let header = http::Response::builder()
                .status(401)
                .header("Content-Type", "application/json")
                .header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm))
                .header("Content-Length", body.len().to_string())
                .body(())
                .unwrap();
            let (parts, _) = header.into_parts();
            session
                .write_response_header(Box::new(parts.into()), false)
                .await?;
            session
                .write_response_body(Some(bytes::Bytes::from(body)), true)
                .await?;
            Ok(true)
        }
        RuleGroupCheckResult::RateLimited { retry_after_secs } => {
            let body = r#"{"error":"rate limit exceeded"}"#;
            let header = http::Response::builder()
                .status(429)
                .header("Content-Type", "application/json")
                .header("Retry-After", retry_after_secs.to_string())
                .header("Content-Length", body.len().to_string())
                .body(())
                .unwrap();
            let (parts, _) = header.into_parts();
            session
                .write_response_header(Box::new(parts.into()), false)
                .await?;
            session
                .write_response_body(Some(bytes::Bytes::from(body)), true)
                .await?;
            Ok(true)
        }
    }
}

pub struct RequestCtx {
    pub host: String,
    pub route: Option<RouteEntry>,
    pub client_ip: std::net::IpAddr,
    /// 本次请求选中的 upstream 目标地址（用于熔断器上报）
    pub selected_upstream: Option<String>,
    /// 缓存键（用于 response_filter 阶段存储缓存）
    pub cache_key: Option<String>,
    /// 缓存响应体累积（用于 response_body_filter 阶段累积 body）
    pub cache_body_buf: Option<Vec<u8>>,
    /// 请求开始时间（用于计算延迟）
    pub request_start: Option<std::time::Instant>,
    /// 匹配到的 Location 规则（路径级高级路由）
    pub matched_location: Option<LocationRule>,
}

impl Default for RequestCtx {
    fn default() -> Self {
        Self {
            host: String::new(),
            route: None,
            client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            selected_upstream: None,
            cache_key: None,
            cache_body_buf: None,
            request_start: None,
            matched_location: None,
        }
    }
}

#[async_trait]
impl ProxyHttp for MellonaProxyLogic {
    type CTX = RequestCtx;
    fn new_ctx(&self) -> RequestCtx {
        RequestCtx::default()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut RequestCtx) -> Result<bool> {
        ctx.request_start = Some(std::time::Instant::now());
        let host = extract_host(session);
        let path = session.req_header().uri.path().to_string();

        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/")
            && let Some(key_auth) = self.shared.acme_tokens.get(token)
        {
            let body = bytes::Bytes::from(key_auth.clone());
            let header = http::Response::builder()
                .status(200)
                .header("Content-Type", "text/plain")
                .header("Content-Length", body.len().to_string())
                .header("Cache-Control", "no-store")
                .body(())
                .unwrap();
            let (parts, _) = header.into_parts();
            session
                .write_response_header(Box::new(parts.into()), false)
                .await?;
            session.write_response_body(Some(body), true).await?;
            return Ok(true);
        }

        let route = find_route(&self.shared, &host);

        if route.is_none() {
            return self.handle_default_site(session).await;
        }

        let route = route.unwrap();

        ctx.host = host.clone();
        ctx.route = Some(route.clone());

        if !route.enabled {
            session.respond_error(503).await?;
            return Ok(true);
        }

        // 路径级 Location 规则匹配（优先于路由级别的类型判断）
        if !route.locations.is_empty() {
            if let Some(location) = match_location(&route.locations, &path) {
                match location.action.as_str() {
                    "redirect" | "proxy" | "rewrite" | "inherit" => {
                        // 存入 ctx，统一在 ACL 检查之后处理
                        // inherit: 仅用于 ACL 拦截，流量仍走父路由 upstream
                        tracing::debug!(host = %host, path = %path, action = %location.action, "Location 规则匹配");
                        ctx.matched_location = Some(location.clone());
                    }
                    _ => {
                        tracing::warn!(action = %location.action, "未知的 Location 动作类型");
                    }
                }
            }
        }

        // force_https 重定向必须在 ACL 之前（否则 HTTP 请求也会被 ACL 拦截）
        if !self.is_https && route.force_https && !host.is_empty() {
            return self.redirect_to_https(session, &route, &host).await;
        }

        let direct_ip = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|a| normalize_ip(a.ip()))
            .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        let xff = session
            .req_header()
            .headers
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok());
        let x_real_ip = session
            .req_header()
            .headers
            .get("X-Real-IP")
            .and_then(|v| v.to_str().ok());
        let cf_connecting_ip = session
            .req_header()
            .headers
            .get("CF-Connecting-IP")
            .and_then(|v| v.to_str().ok());

        let trusted_proxies_config = self
            .shared
            .get_setting("trusted_proxies")
            .unwrap_or_default();
        let trusted_proxies = TrustedProxies::from_config(&trusted_proxies_config);
        let client_ip = extract_real_ip(
            direct_ip,
            xff,
            x_real_ip,
            cf_connecting_ip,
            &trusted_proxies,
        );
        ctx.client_ip = client_ip;

        let auth_value = session
            .req_header()
            .headers
            .get("Authorization")
            .and_then(|v| v.to_str().ok());
        let auth_header: Option<String> = auth_value
            .and_then(|v| {
                v.strip_prefix("Basic ")
                    .or_else(|| v.strip_prefix("basic "))
            })
            .map(|s| s.to_string());
        let has_bearer = auth_value
            .map(|v| v.starts_with("Bearer ") || v.starts_with("bearer "))
            .unwrap_or(false);

        // ACL 检查：Location 级优先，无则用 SNI 级
        // 核心规则：Location 有 ACL 绑定时，完全替换 SNI 级 ACL（不回退）
        // Location 无 ACL 绑定时，沿用 SNI 级 ACL
        // 判断依据：acl_overrides 或 group_overrides 字段（有值 = 有绑定）
        let location_has_acl_binding = ctx
            .matched_location
            .as_ref()
            .is_some_and(|loc| loc.acl_overrides.is_some() || loc.group_overrides.is_some());

        if location_has_acl_binding {
            // Location 有 ACL 绑定：完全替换 SNI 级，只检查 Location 的
            let loc = ctx.matched_location.as_ref().unwrap();

            // 检查 Location 级单规则
            if let Some(checkers) = self.shared.location_acl_checkers.get(&loc.id) {
                for checker in checkers.value() {
                    let result =
                        checker.check(&client_ip, &host, auth_header.as_deref(), has_bearer);
                    if result != RuleGroupCheckResult::Allow {
                        tracing::debug!(host = %host, path = %path, ip = %client_ip, "Location级ACL: 请求被拦截");
                        let handled = handle_check_result(session, result).await?;
                        if handled {
                            return Ok(true);
                        }
                    }
                }
            }

            // 检查 Location 级规则组
            if let Some(group_ids) = &loc.group_overrides {
                for gid in group_ids {
                    if let Some(checker) = self.shared.rule_group_checkers.get(gid) {
                        let result =
                            checker.check(&client_ip, &host, auth_header.as_deref(), has_bearer);
                        if result != RuleGroupCheckResult::Allow {
                            tracing::debug!(host = %host, path = %path, ip = %client_ip, group_id = gid, "Location级规则组ACL: 请求被拦截");
                            let handled = handle_check_result(session, result).await?;
                            if handled {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            // Location 有 ACL 绑定但 checker 为空（规则被禁用）→ 放行，不回退 SNI 级
        } else {
            // 无 Location 级 ACL 绑定，使用 SNI 级
            if check_sni_acl(
                &self.shared,
                session,
                &host,
                &client_ip,
                &auth_header,
                has_bearer,
            )
            .await?
            {
                return Ok(true);
            }
        }

        // ACL 检查通过后，处理 redirect/custom 路由
        // Location 级 redirect
        if let Some(ref loc) = ctx.matched_location {
            if loc.action == "redirect" {
                let target = build_redirect_target(&loc.redirect_url, &host, &path, self.is_https);
                let status = loc.redirect_status;
                tracing::debug!(host = %host, path = %path, target = %target, status = status, "Location 规则重定向");

                let header = apply_default_security_headers(
                    http::Response::builder()
                        .status(status)
                        .header("Location", &target),
                )
                .body(())
                .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), true)
                    .await?;
                return Ok(true);
            }
        }

        // 路由级 redirect/custom（Location 规则 proxy/rewrite 匹配后跳过）
        if ctx.matched_location.is_none() {
            if route.route_type == "redirect" {
                return self.handle_redirect(session, &route, &host).await;
            }

            if route.route_type == "custom" {
                return self.handle_custom(session, &route, &host).await;
            }
        }

        let min_ver = &route.min_http_version;
        let client_ver = session.req_header().version;
        let ver_str = match client_ver {
            http::Version::HTTP_09 => "0.9",
            http::Version::HTTP_10 => "1.0",
            http::Version::HTTP_11 => "1.1",
            http::Version::HTTP_2 => "2.0",
            http::Version::HTTP_3 => "3.0",
            _ => "unknown",
        };
        tracing::debug!(host = %host, client_version = ver_str, min_version = %min_ver, "HTTP 版本检查");
        let blocked = match min_ver.as_str() {
            "1.1" => client_ver == http::Version::HTTP_10 || client_ver == http::Version::HTTP_09,
            "2.0" => {
                client_ver == http::Version::HTTP_10
                    || client_ver == http::Version::HTTP_09
                    || client_ver == http::Version::HTTP_11
            }
            _ => false,
        };
        if blocked {
            let body = format!(
                "{{\"error\":\"HTTP version not supported, minimum required: {}\"}}",
                min_ver
            );
            let header = http::Response::builder()
                .status(505)
                .header("Content-Type", "application/json")
                .header("Content-Length", body.len().to_string())
                .body(())
                .unwrap();
            let (parts, _) = header.into_parts();
            session
                .write_response_header(Box::new(parts.into()), false)
                .await?;
            session
                .write_response_body(Some(bytes::Bytes::from(body)), true)
                .await?;
            return Ok(true);
        }

        // 服务端缓存：检查是否有缓存命中，或标记需要缓存
        // gRPC 代理模式跳过缓存（二进制流式数据不可缓存）
        // Location 规则 proxy/rewrite 跳过缓存（上游可能不同，缓存键不区分 Location 规则）
        let location_has_proxy_or_rewrite = ctx
            .matched_location
            .as_ref()
            .map(|l| l.action == "proxy" || l.action == "rewrite")
            .unwrap_or(false);
        // 查找缓存策略：优先路径级，回退 SNI 级
        let cache_policy = mellona_core::cache::find_cache_policy(
            &self.shared.cache_policies,
            &self.shared.cache_path_index,
            &host,
            &path,
        );
        // 路径级缓存覆盖：Location 明确设置 cache_enabled 时，以路径级为准
        let location_cache_override = ctx.matched_location.as_ref().and_then(|l| l.cache_enabled);
        let should_cache = !route.grpc_enabled
            && !location_has_proxy_or_rewrite
            && (location_cache_override.unwrap_or(route.cache_assets))
            && cache_policy.map(|c| c.value().enabled).unwrap_or(false);
        if should_cache {
            let cache_key = mellona_core::cache::DiskCache::make_key(&host, &path);
            if let Some(entry) = self.shared.cache.get(&cache_key) {
                tracing::debug!(host = %host, path = %path, "缓存命中");
                let mut resp_header = http::Response::builder()
                    .status(entry.status)
                    .header("X-Cache", "HIT");
                for (k, v) in &entry.headers {
                    resp_header = resp_header.header(k, v);
                }
                let resp = resp_header.body(()).unwrap();
                let (parts, _) = resp.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), false)
                    .await?;
                session
                    .write_response_body(Some(bytes::Bytes::from(entry.body)), true)
                    .await?;
                return Ok(true);
            }
            // 缓存未命中，标记需要缓存此响应
            ctx.cache_key = Some(cache_key);
            ctx.cache_body_buf = Some(Vec::new());
        }

        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut RequestCtx,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx
            .route
            .as_ref()
            .ok_or_else(|| pingora::Error::new(pingora::ErrorType::HTTPStatus(502)))?;
        if !route.enabled {
            return Err(pingora::Error::new(pingora::ErrorType::HTTPStatus(502)));
        }

        // Location 规则 proxy 动作：使用 Location 指定的上游
        if let Some(ref loc) = ctx.matched_location {
            if loc.action == "proxy" {
                if let Some(ref upstream) = loc.upstream {
                    let (peer_addr, tls_to_upstream, sni) = parse_upstream(upstream);
                    let mut peer = HttpPeer::new(peer_addr.as_str(), tls_to_upstream, sni);
                    if tls_to_upstream && !route.ssl_verify {
                        peer.options.verify_cert = false;
                        peer.options.verify_hostname = false;
                    }
                    if route.upstream_timeout_secs > 0 {
                        let timeout =
                            std::time::Duration::from_secs(route.upstream_timeout_secs as u64);
                        peer.options.connection_timeout = Some(timeout);
                        peer.options.read_timeout = Some(timeout);
                        peer.options.write_timeout = Some(timeout);
                    }
                    return Ok(Box::new(peer));
                }
            }
        }

        // 单后端：直连路径，零 LB 开销
        let upstream_addr = if !route.multi_backend {
            route.upstream.clone()
        } else {
            // 多后端：走 LB + 熔断器
            let lb = mellona_core::LoadBalancer::new(
                &route.upstream,
                &route.lb_policy,
                &route.lb_weights,
            );
            let cb_config = mellona_core::CircuitBreakerRouteConfig {
                enabled: route.circuit_breaker_enabled,
                window_secs: route.cb_window_secs,
                failure_percent: route.cb_failure_percent,
                min_requests: route.cb_min_requests,
                recovery_timeout_secs: route.cb_recovery_secs,
                slow_start_secs: route.slow_start_secs,
                slow_start_start_percent: route.slow_start_start_percent as f64 / 100.0,
                slow_start_failure_percent: route.slow_start_failure_percent,
                slow_start_min_probes: route.slow_start_min_probes,
            };
            let canary_target_index = if route.canary_enabled && route.canary_status == "running" {
                // 检查金丝雀渐进是否已完成
                if let Some(gw) = self.shared.canary_weights.get(&ctx.host) {
                    if gw.is_complete() {
                        // 渐进完成，自动标记为 completed
                        drop(gw);
                        self.shared.canary_weights.remove(&ctx.host);
                        if let Some(mut r) = self.shared.routes.get_mut(&ctx.host) {
                            // 二次检查：防止并发请求重复写入
                            if r.canary_status == "running" {
                                r.canary_status = "completed".to_string();
                                // 发射金丝雀完成事件
                                self.shared.event_bus.emit(Event::new(
                                    "canary_completed",
                                    &ctx.host,
                                    "金丝雀发布已完成，流量已全量切换至新版本",
                                ));
                                // 异步持久化到数据库
                                if let Some(pool) = &self.db_pool {
                                    let pool = pool.clone();
                                    let domain = ctx.host.clone();
                                    let route_snapshot = r.value().clone();
                                    tokio::spawn(async move {
                                        let _ = mellona_db::dao::routes_dao::update(
                                            &pool,
                                            &domain,
                                            &route_snapshot,
                                        )
                                        .await;
                                    });
                                }
                            }
                        }
                        None
                    } else {
                        Some(route.canary_target_index)
                    }
                } else {
                    Some(route.canary_target_index)
                }
            } else {
                None
            };
            let selected = lb
                .select_available(
                    &ctx.client_ip,
                    Some(&self.shared.circuit_breakers),
                    &ctx.host,
                    &cb_config,
                    Some(&self.shared.canary_weights),
                    canary_target_index,
                )
                .ok_or_else(|| pingora::Error::new(pingora::ErrorType::HTTPStatus(503)))?;
            ctx.selected_upstream = Some(selected.1.to_string());
            selected.1.to_string()
        };

        let (peer_addr, tls_to_upstream, sni) = parse_upstream(&upstream_addr);

        let mut peer = HttpPeer::new(peer_addr.as_str(), tls_to_upstream, sni);
        if tls_to_upstream && !route.ssl_verify {
            peer.options.verify_cert = false;
            peer.options.verify_hostname = false;
        }

        // gRPC 代理模式：强制 HTTP/2 上游连接
        if route.grpc_enabled {
            peer.options.alpn = pingora::protocols::tls::ALPN::H2;
        }

        // 设置上游超时
        // gRPC 模式：未设置超时时使用 300s（流式调用可能持续很长时间）
        let effective_timeout = if route.upstream_timeout_secs > 0 {
            route.upstream_timeout_secs as u64
        } else if route.grpc_enabled {
            300
        } else {
            0
        };
        if effective_timeout > 0 {
            let timeout = std::time::Duration::from_secs(effective_timeout);
            peer.options.connection_timeout = Some(timeout);
            peer.options.read_timeout = Some(timeout);
            peer.options.write_timeout = Some(timeout);
        }
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut RequestCtx,
    ) -> Result<()> {
        let proto = if self.is_https { "https" } else { "http" };
        upstream_request.insert_header("X-Forwarded-Proto", proto)?;

        if let Some(upgrade) = session.req_header().headers.get("Upgrade").cloned() {
            upstream_request.insert_header("Upgrade", upgrade)?;
            upstream_request.insert_header("Connection", "Upgrade")?;
        }

        let direct_ip = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|inet| normalize_ip(inet.ip()).to_string())
            .unwrap_or_default();

        let xff = session
            .req_header()
            .headers
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());

        // 复用 request_filter 中已解析的 client_ip，避免重复解析 XFF/X-Real-IP/CF-Connecting-IP
        let real_client_ip_str = ctx.client_ip.to_string();

        if let Some(ref existing_xff) = xff {
            upstream_request.insert_header(
                "X-Forwarded-For",
                format!("{}, {}", existing_xff, direct_ip),
            )?;
        } else {
            upstream_request.insert_header("X-Forwarded-For", &direct_ip)?;
        }
        upstream_request.insert_header("X-Real-IP", &real_client_ip_str)?;

        if ctx.route.as_ref().is_some_and(|r| r.route_type == "proxy")
            || ctx
                .matched_location
                .as_ref()
                .is_some_and(|l| l.action == "proxy")
        {
            let host = ctx.host.clone();
            if !host.is_empty() {
                upstream_request.insert_header("X-Forwarded-Host", &host)?;
            }
        }

        // Location 规则 rewrite 动作：重写请求路径
        if let Some(ref loc) = ctx.matched_location {
            if loc.action == "rewrite" {
                let path = upstream_request.uri.path();
                let pattern = loc.rewrite_pattern.as_deref().unwrap_or("");
                let replacement = loc.rewrite_replacement.as_deref().unwrap_or("");
                let new_path = if pattern.is_empty() {
                    path.to_string()
                } else {
                    match self.get_cached_regex(pattern) {
                        Some(re) => re.replace(path, replacement).to_string(),
                        None => path.to_string(),
                    }
                };
                if new_path != path {
                    tracing::debug!(path = %path, new_path = %new_path, "Location 规则重写路径");
                    if let Err(e) = upstream_request.set_raw_path(new_path.as_bytes()) {
                        tracing::warn!(error = %e, "Location rewrite 设置路径失败");
                    }
                }
            }
        }

        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut RequestCtx,
    ) -> Result<()> {
        if upstream_response.status.as_u16() == 101 {
            return Ok(());
        }

        if let Some(r) = &ctx.route {
            // gRPC 代理模式：跳过安全响应头和缓存头（gRPC 客户端不需要）
            if !r.grpc_enabled {
                apply_route_security_headers_to_response(upstream_response, r, self.is_https)?;

                if r.cache_assets && r.enabled {
                    let path = _session.req_header().uri.path();
                    if mellona_core::cache::is_static_asset(path) {
                        upstream_response
                            .insert_header("Cache-Control", "public, max-age=86400")?;
                    }
                }
            }
        }

        upstream_response.remove_header("Server");
        upstream_response.insert_header("Server", "Mellona")?;

        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
        ctx: &mut RequestCtx,
    ) -> std::result::Result<Option<std::time::Duration>, Box<pingora::Error>>
    where
        RequestCtx: Send + Sync,
    {
        // 累积响应体用于服务端缓存
        const MAX_CACHEABLE_BODY_SIZE: usize = 10 * 1024 * 1024; // 10MB
        if ctx.cache_key.is_some()
            && let Some(ref mut buf) = ctx.cache_body_buf
            && let Some(b) = body
        {
            buf.extend_from_slice(b);
            if buf.len() > MAX_CACHEABLE_BODY_SIZE {
                ctx.cache_key = None;
                ctx.cache_body_buf = None;
            }
        }
        Ok(None)
    }

    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora::Error>,
        ctx: &mut RequestCtx,
    ) {
        // 上报请求结果到熔断器
        if let Some(ref upstream_target) = ctx.selected_upstream
            && !ctx.host.is_empty()
        {
            let route = ctx.route.as_ref();
            let cb_enabled = route.map(|r| r.circuit_breaker_enabled).unwrap_or(true);
            if cb_enabled {
                // 检查上游响应码：5xx 视为失败
                let upstream_5xx = e.is_none()
                    && session
                        .response_written()
                        .map(|r| r.status.as_u16() >= 500 && r.status.as_u16() < 600)
                        .unwrap_or(false);

                let is_success = e.is_none() && !upstream_5xx;
                let is_failure = upstream_5xx || e.is_some_and(|err| !is_timeout_error(err));

                if is_success || is_failure {
                    if let Some(transition) = mellona_core::report_upstream_result(
                        &self.shared.circuit_breakers,
                        &ctx.host,
                        upstream_target,
                        is_success,
                    ) {
                        let detail = format!(
                            "{} -> {} (target: {})",
                            transition.old_state, transition.new_state, transition.target
                        );

                        // 通过 EventBus 发射事件
                        self.shared.event_bus.emit(Event::new(
                            "circuit_breaker",
                            &ctx.host,
                            &detail,
                        ));

                        // 路由级 Webhook（向后兼容）
                        self.shared.send_health_webhook(&transition);
                    }

                    // 金丝雀自动回滚检测：复用熔断器滑动窗口，但用金丝雀独立阈值
                    if let Some(route) = ctx.route.as_ref()
                        && route.canary_enabled
                        && route.canary_status == "running"
                    {
                        let canary_target = &route
                            .upstream
                            .split(',')
                            .map(|s| s.trim())
                            .collect::<Vec<_>>();
                        if let Some(target_str) =
                            canary_target.get(route.canary_target_index as usize)
                        {
                            let cb_key = format!("{}|{}", ctx.host, target_str);
                            if let Some(breaker) = self.shared.circuit_breakers.get(&cb_key)
                                && breaker.exceeds_canary_threshold(
                                    route.canary_error_threshold_percent,
                                    route.canary_min_requests,
                                )
                            {
                                tracing::warn!(
                                    domain = %ctx.host,
                                    target = %target_str,
                                    threshold = route.canary_error_threshold_percent,
                                    "金丝雀目标错误率超过阈值，自动回滚"
                                );
                                // 移除金丝雀权重
                                self.shared.canary_weights.remove(&ctx.host);
                                // 更新路由状态
                                if let Some(mut r) = self.shared.routes.get_mut(&ctx.host) {
                                    // 二次检查：防止并发请求重复写入
                                    if r.canary_status == "running" {
                                        r.canary_status = "rolled_back".to_string();
                                        r.canary_enabled = false;
                                        if let Some(pool) = &self.db_pool {
                                            let pool = pool.clone();
                                            let domain = ctx.host.clone();
                                            let route_snapshot = r.value().clone();
                                            tokio::spawn(async move {
                                                let _ = mellona_db::dao::routes_dao::update(
                                                    &pool,
                                                    &domain,
                                                    &route_snapshot,
                                                )
                                                .await;
                                            });
                                        }
                                    }
                                }
                                // 通过 EventBus 发射金丝雀回滚事件
                                self.shared.event_bus.emit(Event::new(
                                    "canary_rollback",
                                    &ctx.host,
                                    &format!("金丝雀自动回滚：目标 {} 错误率超过阈值", target_str),
                                ));
                            }
                        }
                    }
                } else if let Some(err) = e
                    && is_timeout_error(err)
                {
                    tracing::debug!(
                        domain = %ctx.host,
                        target = %upstream_target,
                        "上游超时，不触发熔断"
                    );
                }
            }
        }

        if let Some(err) = e {
            let err_str = err.to_string();
            if err_str.contains("stream no longer needed")
                || err_str.contains("Downstream ReadError")
            {
                tracing::debug!(path = %session.req_header().uri.path(), "客户端断开连接: {}", err_str);
            } else {
                tracing::error!(path = %session.req_header().uri.path(), "代理错误: {}", err_str);
            }
        }
        if let Some(resp) = session.response_written() {
            let status = resp.status.as_u16();
            let bytes_sent = session.body_bytes_sent() as u64;
            let bytes_received = session.upstream_body_bytes_received() as u64;
            let path = session.req_header().uri.path();
            let is_api_traffic = path.starts_with("/api/");
            let matched_route = ctx.route.is_some() && !is_api_traffic;

            // 计算延迟
            let latency_ms = ctx
                .request_start
                .map(|start| start.elapsed().as_secs_f64() * 1000.0);

            // 路由名（用于 per-route 统计）
            let route_name = if matched_route {
                Some(ctx.host.as_str())
            } else {
                None
            };

            // 写入内存 DashMap（前端 status 按钮数据源）
            self.shared.metrics.record_request_with_route(
                status,
                bytes_sent,
                bytes_received,
                matched_route,
                route_name,
                latency_ms,
            );

            // 写入 Prometheus 指标（SigNoz 数据源）
            let method = session.req_header().method.as_str();
            metrics::counter!("http_requests_total",
                "route" => ctx.host.clone(),
                "method" => method.to_string(),
                "status" => status.to_string(),
            )
            .increment(1);
            if let Some(lat_ms) = latency_ms {
                metrics::histogram!("http_request_duration_seconds",
                    "route" => ctx.host.clone(),
                )
                .record(lat_ms / 1000.0);
            }
        }

        // 服务端缓存：存储缓存条目（响应完成后，且无错误时才缓存）
        if e.is_none()
            && let (Some(cache_key), Some(body_buf)) = (&ctx.cache_key, &ctx.cache_body_buf)
            && let Some(resp) = session.response_written()
        {
            let status = resp.status.as_u16();
            let path = session.req_header().uri.path();
            // 只缓存 200 响应
            if status == 200 && mellona_core::cache::is_static_asset(path) {
                // 检查路径前缀过滤（继承 SNI 级配置）
                let path_prefixes = ctx
                    .route
                    .as_ref()
                    .map(|r| &r.cache_path_prefixes)
                    .cloned()
                    .unwrap_or_default();
                if mellona_core::cache::matches_path_prefix(path, &path_prefixes) {
                    let mut headers = HashMap::new();
                    for (name, value) in resp.headers.iter() {
                        let name_str = name.as_str().to_string();
                        if let Ok(val_str) = value.to_str() {
                            // 不缓存 hop-by-hop 头
                            if !matches!(
                                name_str.to_lowercase().as_str(),
                                "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
                            ) {
                                headers.insert(name_str, val_str.to_string());
                            }
                        }
                    }
                    // TTL：优先 Location 级覆盖，回退 SNI 级，默认 86400
                    let ttl = ctx
                        .matched_location
                        .as_ref()
                        .and_then(|l| l.cache_ttl_seconds)
                        .or_else(|| {
                            ctx.route.as_ref().and_then(|r| {
                                if r.cache_ttl_seconds > 0 {
                                    Some(r.cache_ttl_seconds)
                                } else {
                                    None
                                }
                            })
                        })
                        .unwrap_or(86400);
                    let entry = mellona_core::cache::CacheEntry {
                        status,
                        headers,
                        body: body_buf.clone(),
                        expires_at: std::time::SystemTime::now()
                            + std::time::Duration::from_secs(ttl as u64),
                    };
                    self.shared.cache.set(cache_key, &entry);
                    tracing::debug!(host = %ctx.host, path = %path, size = body_buf.len(), "缓存已存储");
                }
            }
        }
    }
}

impl MellonaProxyLogic {
    /// 获取或编译正则表达式（带缓存）
    fn get_cached_regex(&self, pattern: &str) -> Option<regex::Regex> {
        // 先尝试读缓存
        if let Ok(cache) = self.regex_cache.read() {
            if let Some(re) = cache.get(pattern) {
                return Some(re.clone());
            }
        }
        // 缓存未命中，编译并写入
        match regex::Regex::new(pattern) {
            Ok(re) => {
                if let Ok(mut cache) = self.regex_cache.write() {
                    cache.insert(pattern.to_string(), re.clone());
                }
                Some(re)
            }
            Err(_) => None,
        }
    }

    async fn handle_custom(
        &self,
        session: &mut Session,
        route: &RouteEntry,
        host: &str,
    ) -> Result<bool> {
        if !self.is_https && route.force_https {
            return self.redirect_to_https(session, route, host).await;
        }

        if let (Some(header_name), Some(header_value)) = (
            &route.conditional_header_name,
            &route.conditional_header_value,
        ) {
            if !header_name.is_empty() && !header_value.is_empty() {
                let matches = session
                    .req_header()
                    .headers
                    .get(header_name)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.contains(header_value.as_str()))
                    .unwrap_or(false);
                if !matches {
                    session.respond_error(404).await?;
                    return Ok(true);
                }
            }
        }

        let effective_path = if let (Some(pattern), Some(replacement)) =
            (&route.url_rewrite_pattern, &route.url_rewrite_replacement)
        {
            match self.get_cached_regex(pattern) {
                Some(re) => {
                    let original = session.req_header().uri.path();
                    re.replace(original, replacement.as_str()).to_string()
                }
                None => session.req_header().uri.path().to_string(),
            }
        } else {
            session.req_header().uri.path().to_string()
        };

        let status_code = if route.custom_status_code > 0 {
            route.custom_status_code
        } else {
            // 兼容旧数据：custom_status_code 为 0 时，从 URL 路径推断
            let path_segments: Vec<&str> = effective_path
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();
            let last_segment = path_segments.last().copied().unwrap_or("");
            match last_segment {
                "404" => 404,
                "503" => 503,
                _ => 200,
            }
        };

        let body_content = route
            .custom_content
            .as_deref()
            .unwrap_or("<html><body><h1>Custom Page</h1></body></html>");

        let (body, content_type) = if route.custom_content_type == "file" {
            match read_local_file(body_content).await {
                Some((data, ct)) => (data, ct),
                None => {
                    let err_body = bytes::Bytes::from_static(b"<html><body><h1>404 Not Found</h1><p>The requested page was not found on this server.</p></body></html>");
                    let header = apply_route_security_headers(
                        http::Response::builder()
                            .status(404)
                            .header("Content-Type", "text/html; charset=utf-8")
                            .header("Content-Length", err_body.len().to_string()),
                        route,
                        self.is_https,
                    )
                    .body(())
                    .unwrap();
                    let (parts, _) = header.into_parts();
                    session
                        .write_response_header(Box::new(parts.into()), false)
                        .await?;
                    session.write_response_body(Some(err_body), true).await?;
                    return Ok(true);
                }
            }
        } else {
            (
                bytes::Bytes::from(body_content.to_string()),
                "text/html; charset=utf-8",
            )
        };

        let mut header = http::Response::builder()
            .status(status_code)
            .header("Content-Type", content_type)
            .header("Content-Length", body.len().to_string());

        if let Some(headers_json) = &route.custom_headers
            && let Ok(map) =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(headers_json)
        {
            for (key, val) in map {
                match val {
                    serde_json::Value::String(s) => {
                        if let Ok(hv) = http::HeaderValue::from_str(s.as_str()) {
                            header = header.header(key.clone(), hv);
                        } else {
                            tracing::debug!(key = %key, "自定义响应头值非法，已跳过");
                        }
                    }
                    serde_json::Value::Array(arr) => {
                        for v in arr {
                            if let serde_json::Value::String(s) = v {
                                if let Ok(hv) = http::HeaderValue::from_str(s.as_str()) {
                                    header = header.header(key.clone(), hv);
                                } else {
                                    tracing::debug!(key = %key, "自定义响应头值非法，已跳过");
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let header = apply_route_security_headers(header, route, self.is_https);

        let resp = header.body(()).unwrap();
        let (parts, _) = resp.into_parts();
        session
            .write_response_header(Box::new(parts.into()), false)
            .await?;
        session.write_response_body(Some(body), true).await?;
        Ok(true)
    }

    /// force_https 重定向：将 HTTP 请求 301 到 HTTPS
    async fn redirect_to_https(
        &self,
        session: &mut Session,
        route: &RouteEntry,
        host: &str,
    ) -> Result<bool> {
        let path_and_query = session
            .req_header()
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let location = format!("https://{}{}", host, path_and_query);
        let header = http::Response::builder()
            .status(301)
            .header("Location", &location);
        let header = apply_route_security_headers(header, route, self.is_https);
        let resp = header.body(()).unwrap();
        let (parts, _) = resp.into_parts();
        session
            .write_response_header(Box::new(parts.into()), true)
            .await?;
        Ok(true)
    }

    async fn handle_redirect(
        &self,
        session: &mut Session,
        route: &RouteEntry,
        host: &str,
    ) -> Result<bool> {
        if !self.is_https && route.force_https {
            return self.redirect_to_https(session, route, host).await;
        }

        let forward_domain = match &route.forward_domain {
            Some(d) if !d.is_empty() => d.clone(),
            _ => {
                session.respond_error(502).await?;
                return Ok(true);
            }
        };

        let scheme = route.forward_scheme.as_deref().unwrap_or("https");
        let path_and_query = session
            .req_header()
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");

        let location = if route.preserve_path {
            format!("{}://{}{}", scheme, forward_domain, path_and_query)
        } else {
            format!("{}://{}", scheme, forward_domain)
        };

        let code = route.redirect_status_code;
        let header = http::Response::builder()
            .status(code)
            .header("Location", &location);
        let header = apply_route_security_headers(header, route, self.is_https);

        let resp = header.body(()).unwrap();
        let (parts, _) = resp.into_parts();
        session
            .write_response_header(Box::new(parts.into()), true)
            .await?;
        Ok(true)
    }

    async fn handle_default_site(&self, session: &mut Session) -> Result<bool> {
        let site_type = self
            .shared
            .get_setting("default_site_type")
            .unwrap_or_else(|| "444".to_string());

        match site_type.as_str() {
            "444" => {
                session.shutdown().await;
                Ok(true)
            }
            "welcome" => {
                let body = bytes::Bytes::from_static(include_bytes!("welcome.html"));
                let header = apply_default_security_headers(
                    http::Response::builder()
                        .status(200)
                        .header("Content-Type", "text/html; charset=utf-8")
                        .header("Content-Length", body.len().to_string()),
                )
                .body(())
                .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), false)
                    .await?;
                session.write_response_body(Some(body), true).await?;
                Ok(true)
            }
            "error" => {
                let body = bytes::Bytes::from_static(b"<html><body><h1>502 Bad Gateway</h1><p>The server is not configured for this request.</p></body></html>");
                let header = apply_default_security_headers(
                    http::Response::builder()
                        .status(502)
                        .header("Content-Type", "text/html; charset=utf-8")
                        .header("Content-Length", body.len().to_string()),
                )
                .body(())
                .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), false)
                    .await?;
                session.write_response_body(Some(body), true).await?;
                Ok(true)
            }
            "redirect" => {
                let target = self
                    .shared
                    .get_setting("default_site_value")
                    .unwrap_or_default();
                if target.is_empty() {
                    session.respond_error(404).await?;
                    return Ok(true);
                }
                let header = apply_default_security_headers(
                    http::Response::builder()
                        .status(301)
                        .header("Location", &target),
                )
                .body(())
                .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), true)
                    .await?;
                Ok(true)
            }
            "custom" => {
                let content = self
                    .shared
                    .get_setting("default_site_value")
                    .unwrap_or_default();
                if content.is_empty() {
                    session.respond_error(404).await?;
                    return Ok(true);
                }
                let body = bytes::Bytes::from(content);
                let header = apply_default_security_headers(
                    http::Response::builder()
                        .status(200)
                        .header("Content-Type", "text/html; charset=utf-8")
                        .header("Content-Length", body.len().to_string()),
                )
                .body(())
                .unwrap();
                let (parts, _) = header.into_parts();
                session
                    .write_response_header(Box::new(parts.into()), false)
                    .await?;
                session.write_response_body(Some(body), true).await?;
                Ok(true)
            }
            "file" => {
                let file_path = self
                    .shared
                    .get_setting("default_site_value")
                    .unwrap_or_default();
                if file_path.is_empty() {
                    session.respond_error(404).await?;
                    return Ok(true);
                }
                match read_local_file(&file_path).await {
                    Some((body, content_type)) => {
                        let header = apply_default_security_headers(
                            http::Response::builder()
                                .status(200)
                                .header("Content-Type", content_type)
                                .header("Content-Length", body.len().to_string()),
                        )
                        .body(())
                        .unwrap();
                        let (parts, _) = header.into_parts();
                        session
                            .write_response_header(Box::new(parts.into()), false)
                            .await?;
                        session.write_response_body(Some(body), true).await?;
                    }
                    None => {
                        session.respond_error(500).await?;
                    }
                }
                Ok(true)
            }
            _ => {
                session.respond_error(404).await?;
                Ok(true)
            }
        }
    }
}

/// 按优先级匹配 Location 规则（已按 priority DESC 排序）
fn match_location<'a>(locations: &'a [LocationRule], path: &str) -> Option<&'a LocationRule> {
    for loc in locations {
        if !loc.enabled {
            continue;
        }
        let matched = match loc.match_type.as_str() {
            "exact" => path == loc.path_pattern,
            _ => path.starts_with(&loc.path_pattern), // prefix（默认）
        };
        if matched {
            return Some(loc);
        }
    }
    None
}

/// 构建 Location 规则的重定向目标 URL
/// 支持变量：$scheme, $host, $path
fn build_redirect_target(
    redirect_url: &Option<String>,
    host: &str,
    path: &str,
    is_https: bool,
) -> String {
    let url = match redirect_url {
        Some(u) if !u.is_empty() => u.clone(),
        _ => {
            return format!(
                "{}://{}{}",
                if is_https { "https" } else { "http" },
                host,
                path
            );
        }
    };

    let scheme = if is_https { "https" } else { "http" };
    url.replace("$scheme", scheme)
        .replace("$host", host)
        .replace("$path", path)
}

/// SNI 级 ACL 检查（单规则 + 规则组）
/// 返回 Ok(true) 表示请求已被拦截处理，Ok(false) 表示放行
async fn check_sni_acl(
    shared: &SharedState,
    session: &mut Session,
    host: &str,
    client_ip: &std::net::IpAddr,
    auth_header: &Option<String>,
    has_bearer: bool,
) -> Result<bool> {
    if let Some(checkers) = shared.domain_acl_rules.get(host) {
        for checker in checkers.value() {
            let result = checker.check(client_ip, host, auth_header.as_deref(), has_bearer);
            if result != RuleGroupCheckResult::Allow {
                tracing::debug!(host = %host, ip = %client_ip, "单规则ACL: 请求被拦截");
                let handled = handle_check_result(session, result).await?;
                if handled {
                    return Ok(true);
                }
            }
        }
    } else if let Some(group_ids) = shared.domain_rule_groups.get(host) {
        for gid in group_ids.value() {
            if let Some(checker) = shared.rule_group_checkers.get(gid) {
                let result = checker.check(client_ip, host, auth_header.as_deref(), has_bearer);
                if result != RuleGroupCheckResult::Allow {
                    tracing::debug!(host = %host, ip = %client_ip, "规则组ACL: 请求被拦截");
                    let handled = handle_check_result(session, result).await?;
                    if handled {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}
