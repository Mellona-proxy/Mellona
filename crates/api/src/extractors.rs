use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use mellona_core::normalize_ip;
use mellona_core::realip::{TrustedProxies, extract_real_ip, is_internal_ip};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crate::state::AppState;

pub struct RealIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for RealIp
where
    Arc<AppState>: FromRef<S>,
{
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        let app_state: Arc<AppState> = FromRef::from_ref(state);
        let real_ip = extract_real_ip_from_request(parts, &app_state.shared);
        std::future::ready(Ok(RealIp(normalize_ip(real_ip))))
    }
}

fn extract_real_ip_from_request(parts: &Parts, shared: &mellona_core::SharedState) -> IpAddr {
    let connect_ip = parts
        .extensions
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| normalize_ip(ci.0.ip()));

    let direct_ip = connect_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let xff = parts
        .headers
        .get("X-Forwarded-For")
        .and_then(|v| v.to_str().ok());
    let x_real_ip = parts.headers.get("X-Real-IP").and_then(|v| v.to_str().ok());
    let cf_connecting_ip = parts
        .headers
        .get("CF-Connecting-IP")
        .and_then(|v| v.to_str().ok());

    // 从 SharedState 的 settings_cache 读取 trusted_proxies，与代理层保持一致
    let trusted_proxies_config = shared.get_setting("trusted_proxies").unwrap_or_default();
    let trusted_proxies = TrustedProxies::from_config(&trusted_proxies_config);

    if trusted_proxies.is_empty() {
        let is_loopback_or_internal =
            connect_ip.is_some_and(|ip| ip.is_loopback() || is_internal_ip(&ip));
        if is_loopback_or_internal {
            if let Some(ip) = parse_x_forwarded_for(parts) {
                return normalize_ip(ip);
            }
            if let Some(ip) = parse_x_real_ip(parts) {
                return normalize_ip(ip);
            }
        }
        return direct_ip;
    }

    extract_real_ip(
        direct_ip,
        xff,
        x_real_ip,
        cf_connecting_ip,
        &trusted_proxies,
    )
}

fn parse_x_forwarded_for(parts: &Parts) -> Option<IpAddr> {
    parts
        .headers
        .get("X-Forwarded-For")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
}

fn parse_x_real_ip(parts: &Parts) -> Option<IpAddr> {
    parts
        .headers
        .get("X-Real-IP")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
}
