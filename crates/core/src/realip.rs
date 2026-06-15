use crate::normalize_ip;
use std::net::IpAddr;

pub struct TrustedProxies {
    cidrs: Vec<ipnet::IpNet>,
}

impl TrustedProxies {
    pub fn from_config(config: &str) -> Self {
        let cidrs = config
            .split(',')
            .filter_map(|s| {
                let s = s.trim();
                if s.is_empty() {
                    return None;
                }
                if s.contains('/') {
                    s.parse::<ipnet::IpNet>().ok()
                } else {
                    let ip: IpAddr = s.parse().ok()?;
                    match ip {
                        IpAddr::V4(_) => format!("{}/32", s).parse().ok(),
                        IpAddr::V6(_) => format!("{}/128", s).parse().ok(),
                    }
                }
            })
            .collect();
        Self { cidrs }
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.cidrs.iter().any(|net| net.contains(ip))
    }
}

/// 判断 IP 是否为非公网地址（私网/保留/组播等）
///
/// 覆盖 IPv4: 0/8, 10/8, 100.64/10(CGN), 127/8, 169.254/16,
/// 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16,
/// 198.18/15, 198.51.100/24, 203.0.113/24, 224/4(组播), 240/4(保留)
/// 覆盖 IPv6: ::1/128(环回), fe80::/10(链路本地), fc00::/7(ULA), ff00::/8(组播)
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 0.0.0.0/8 (this network)
            if o[0] == 0 {
                return true;
            }
            // 10.0.0.0/8 (RFC1918)
            if o[0] == 10 {
                return true;
            }
            // 100.64.0.0/10 (CGN, RFC6598)
            if o[0] == 100 && (o[1] & 0xC0) == 64 {
                return true;
            }
            // 127.0.0.0/8 (loopback)
            if o[0] == 127 {
                return true;
            }
            // 169.254.0.0/16 (link-local)
            if o[0] == 169 && o[1] == 254 {
                return true;
            }
            // 172.16.0.0/12 (RFC1918)
            if o[0] == 172 && o[1] >= 16 && o[1] <= 31 {
                return true;
            }
            // 192.0.0.0/24 (IETF protocol assignments, RFC6890)
            if o[0] == 192 && o[1] == 0 && o[2] == 0 {
                return true;
            }
            // 192.0.2.0/24 (documentation, RFC5737)
            if o[0] == 192 && o[1] == 0 && o[2] == 2 {
                return true;
            }
            // 192.168.0.0/16 (RFC1918)
            if o[0] == 192 && o[1] == 168 {
                return true;
            }
            // 198.18.0.0/15 (benchmarking, RFC2544)
            if o[0] == 198 && o[1] >= 18 && o[1] <= 19 {
                return true;
            }
            // 198.51.100.0/24 (documentation, RFC5737)
            if o[0] == 198 && o[1] == 51 && o[2] == 100 {
                return true;
            }
            // 203.0.113.0/24 (documentation, RFC5737)
            if o[0] == 203 && o[1] == 0 && o[2] == 113 {
                return true;
            }
            // 224.0.0.0/4 (multicast) + 240.0.0.0/4 (reserved)
            if o[0] >= 224 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // ::1/128 (loopback)
            if v6.is_loopback() {
                return true;
            }
            // fe80::/10 (link-local)
            if (s[0] & 0xFFC0) == 0xFE80 {
                return true;
            }
            // fc00::/7 (ULA, includes fc00:: and fd00::)
            if (s[0] & 0xFE00) == 0xFC00 {
                return true;
            }
            // ff00::/8 (multicast)
            if (s[0] & 0xFF00) == 0xFF00 {
                return true;
            }
            false
        }
    }
}

/// 判断 IP 是否为我方内网地址（保守版，用于信任决策）
///
/// 仅覆盖确定为我方基础设施的地址段：
/// - IPv4: 10/8, 172.16/12, 192.168/16 (RFC1918), 127/8 (loopback)
/// - IPv6: ::1/128 (环回), fe80::/10 (链路本地)
///
/// 不包含 100.64/10(CGN)、169.254/16(云metadata) 等可能被攻击者利用的地址段，
/// 防止在未配置 trusted_proxies 时，这些地址的客户端通过伪造 XFF 头冒充任意 IP。
pub fn is_internal_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 10.0.0.0/8 (RFC1918)
            if o[0] == 10 {
                return true;
            }
            // 172.16.0.0/12 (RFC1918)
            if o[0] == 172 && o[1] >= 16 && o[1] <= 31 {
                return true;
            }
            // 192.168.0.0/16 (RFC1918)
            if o[0] == 192 && o[1] == 168 {
                return true;
            }
            // 127.0.0.0/8 (loopback)
            if o[0] == 127 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // ::1/128 (loopback)
            if v6.is_loopback() {
                return true;
            }
            // fe80::/10 (link-local)
            if (s[0] & 0xFFC0) == 0xFE80 {
                return true;
            }
            false
        }
    }
}

pub fn extract_real_ip(
    direct_ip: IpAddr,
    xff: Option<&str>,
    x_real_ip: Option<&str>,
    cf_connecting_ip: Option<&str>,
    trusted_proxies: &TrustedProxies,
) -> IpAddr {
    let direct_ip = normalize_ip(direct_ip);

    // 优先级：CF-Connecting-IP > X-Forwarded-For（最右侧非可信IP）> X-Real-IP > 直连IP

    // 1. CF-Connecting-IP：Cloudflare 专属头，Cloudflare 会覆盖客户端伪造的同名头
    if let Some(cf_ip) = cf_connecting_ip
        && let Ok(ip) = cf_ip.trim().parse::<IpAddr>()
    {
        return normalize_ip(ip);
    }

    // 2. X-Forwarded-From：按优先级解析
    if let Some(xff_str) = xff {
        let ips: Vec<&str> = xff_str.split(',').map(|s| s.trim()).collect();

        if !trusted_proxies.is_empty() {
            // 严格模式：从右往左剥去可信代理 IP，取第一个非可信 IP
            for ip_str in ips.into_iter().rev() {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let ip = normalize_ip(ip);
                    if !trusted_proxies.contains(&ip) {
                        return ip;
                    }
                }
            }
        } else if let Some(first) = ips.first() {
            // 未配置 trusted_proxies：取 XFF 最左侧（最原始的客户端 IP）
            if let Ok(ip) = first.parse::<IpAddr>() {
                return normalize_ip(ip);
            }
        }
    }

    // 3. X-Real-IP
    if let Some(xri) = x_real_ip
        && let Ok(ip) = xri.trim().parse::<IpAddr>()
    {
        return normalize_ip(ip);
    }

    // 4. 兜底：直连 IP
    direct_ip
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── is_private_ip IPv4 测试 ──────────────────────────────────────

    #[test]
    fn test_is_private_ip_v4_this_network() {
        assert!(is_private_ip(&"0.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"0.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"0.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_rfc1918_10() {
        assert!(is_private_ip(&"10.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"10.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"10.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_cgn() {
        // 100.64.0.0/10 (CGN, RFC6598)
        // o[0]=100, o[1] & 0xC0 == 64 → o[1] 在 64..127
        assert!(is_private_ip(&"100.64.0.0".parse().unwrap()));
        assert!(is_private_ip(&"100.64.0.1".parse().unwrap()));
        assert!(is_private_ip(&"100.127.255.255".parse().unwrap()));
        // 边界外
        assert!(!is_private_ip(&"100.63.255.255".parse().unwrap()));
        assert!(!is_private_ip(&"100.128.0.0".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_loopback() {
        assert!(is_private_ip(&"127.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"127.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_link_local() {
        assert!(is_private_ip(&"169.254.0.0".parse().unwrap()));
        assert!(is_private_ip(&"169.254.1.1".parse().unwrap()));
        assert!(is_private_ip(&"169.254.255.255".parse().unwrap()));
        // 相邻段不是
        assert!(!is_private_ip(&"169.253.255.255".parse().unwrap()));
        assert!(!is_private_ip(&"169.255.0.0".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_rfc1918_172() {
        // 172.16.0.0/12 → o[0]=172, o[1] in 16..=31
        assert!(is_private_ip(&"172.16.0.0".parse().unwrap()));
        assert!(is_private_ip(&"172.16.0.1".parse().unwrap()));
        assert!(is_private_ip(&"172.31.255.255".parse().unwrap()));
        // 边界外
        assert!(!is_private_ip(&"172.15.255.255".parse().unwrap()));
        assert!(!is_private_ip(&"172.32.0.0".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_ietf_protocol() {
        // 192.0.0.0/24
        assert!(is_private_ip(&"192.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"192.0.0.255".parse().unwrap()));
        assert!(!is_private_ip(&"192.0.1.0".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_documentation() {
        // 192.0.2.0/24 (RFC5737)
        assert!(is_private_ip(&"192.0.2.0".parse().unwrap()));
        assert!(is_private_ip(&"192.0.2.1".parse().unwrap()));
        // 198.51.100.0/24 (RFC5737)
        assert!(is_private_ip(&"198.51.100.0".parse().unwrap()));
        assert!(is_private_ip(&"198.51.100.1".parse().unwrap()));
        // 203.0.113.0/24 (RFC5737)
        assert!(is_private_ip(&"203.0.113.0".parse().unwrap()));
        assert!(is_private_ip(&"203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_rfc1918_192_168() {
        assert!(is_private_ip(&"192.168.0.0".parse().unwrap()));
        assert!(is_private_ip(&"192.168.1.1".parse().unwrap()));
        assert!(is_private_ip(&"192.168.255.255".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_benchmarking() {
        // 198.18.0.0/15 (RFC2544)
        assert!(is_private_ip(&"198.18.0.0".parse().unwrap()));
        assert!(is_private_ip(&"198.18.0.1".parse().unwrap()));
        assert!(is_private_ip(&"198.19.255.255".parse().unwrap()));
        // 边界外
        assert!(!is_private_ip(&"198.17.255.255".parse().unwrap()));
        assert!(!is_private_ip(&"198.20.0.0".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_multicast_and_reserved() {
        // 224.0.0.0/4 (multicast)
        assert!(is_private_ip(&"224.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"239.255.255.255".parse().unwrap()));
        // 240.0.0.0/4 (reserved)
        assert!(is_private_ip(&"240.0.0.0".parse().unwrap()));
        assert!(is_private_ip(&"255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v4_public() {
        // 公网 IP 不应被标记为 private
        assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip(&"1.1.1.1".parse().unwrap()));
        // 203.0.113.1 是 RFC5737 documentation 地址，属于 private，已在 test_is_private_ip_v4_documentation 中测试
        assert!(!is_private_ip(&"142.250.80.46".parse().unwrap()));
        assert!(!is_private_ip(&"99.99.99.99".parse().unwrap()));
    }

    // ── is_private_ip IPv6 测试 ──────────────────────────────────────

    #[test]
    fn test_is_private_ip_v6_loopback() {
        assert!(is_private_ip(&"::1".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v6_link_local() {
        // fe80::/10
        assert!(is_private_ip(&"fe80::1".parse().unwrap()));
        assert!(is_private_ip(&"fe80::".parse().unwrap()));
        assert!(is_private_ip(
            &"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));
        // fe00::/10 不是 link-local（fe80-febf 才是）
        assert!(!is_private_ip(&"fe00::1".parse().unwrap()));
        assert!(!is_private_ip(&"fe7f::1".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v6_ula() {
        // fc00::/7 (includes fc00:: and fd00::)
        assert!(is_private_ip(&"fc00::1".parse().unwrap()));
        assert!(is_private_ip(&"fd00::1".parse().unwrap()));
        assert!(is_private_ip(
            &"fcff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));
        assert!(is_private_ip(
            &"fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));
        // 边界外
        assert!(!is_private_ip(&"fb00::1".parse().unwrap()));
        assert!(!is_private_ip(&"fe00::1".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ip_v6_multicast() {
        // ff00::/8
        assert!(is_private_ip(&"ff00::1".parse().unwrap()));
        assert!(is_private_ip(
            &"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));
    }

    #[test]
    fn test_is_private_ip_v6_public() {
        // 公网 IPv6 不应被标记为 private
        assert!(!is_private_ip(&"2001:db8::1".parse().unwrap())); // documentation 但不在检查列表中
        assert!(!is_private_ip(&"2606:4700:4700::1111".parse().unwrap())); // Cloudflare DNS
    }

    // ── is_internal_ip 测试 ──────────────────────────────────────────

    #[test]
    fn test_is_internal_ip_v4_rfc1918() {
        assert!(is_internal_ip(&"10.0.0.1".parse().unwrap()));
        assert!(is_internal_ip(&"172.16.0.1".parse().unwrap()));
        assert!(is_internal_ip(&"172.31.255.255".parse().unwrap()));
        assert!(is_internal_ip(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn test_is_internal_ip_v4_loopback() {
        assert!(is_internal_ip(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn test_is_internal_ip_v4_not_internal() {
        // CGN 不应被标记为 internal（保守版，防止云 metadata 伪造）
        assert!(!is_internal_ip(&"100.64.0.1".parse().unwrap()));
        // link-local 不应被标记为 internal
        assert!(!is_internal_ip(&"169.254.169.254".parse().unwrap()));
        // 公网
        assert!(!is_internal_ip(&"8.8.8.8".parse().unwrap()));
        // 172.32 不在 172.16/12 范围内
        assert!(!is_internal_ip(&"172.32.0.1".parse().unwrap()));
    }

    #[test]
    fn test_is_internal_ip_v6() {
        assert!(is_internal_ip(&"::1".parse().unwrap()));
        assert!(is_internal_ip(&"fe80::1".parse().unwrap()));
        // ULA 不在 internal 列表（保守版）
        assert!(!is_internal_ip(&"fc00::1".parse().unwrap()));
        assert!(!is_internal_ip(&"fd00::1".parse().unwrap()));
    }

    // ── TrustedProxies 测试 ──────────────────────────────────────────

    #[test]
    fn test_trusted_proxies_from_config() {
        let tp = TrustedProxies::from_config("10.0.0.0/8, 172.16.0.0/12");
        assert!(!tp.is_empty());
        assert!(tp.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(tp.contains(&"172.16.0.1".parse::<IpAddr>().unwrap()));
        assert!(!tp.contains(&"8.8.8.8".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_trusted_proxies_single_ip() {
        let tp = TrustedProxies::from_config("10.0.0.1");
        assert!(tp.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!tp.contains(&"10.0.0.2".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_trusted_proxies_empty() {
        let tp = TrustedProxies::from_config("");
        assert!(tp.is_empty());
    }

    #[test]
    fn test_trusted_proxies_ipv6() {
        let tp = TrustedProxies::from_config("::1, fd00::/8");
        assert!(tp.contains(&"::1".parse::<IpAddr>().unwrap()));
        assert!(tp.contains(&"fd00::1".parse::<IpAddr>().unwrap()));
    }

    // ── extract_real_ip 测试 ──────────────────────────────────────────

    #[test]
    fn test_extract_real_ip_no_headers() {
        let tp = TrustedProxies::from_config("");
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(ip, None, None, None, &tp);
        assert_eq!(result, ip);
    }

    #[test]
    fn test_extract_real_ip_cf_connecting_ip() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(direct, Some("1.2.3.4"), None, Some("5.6.7.8"), &tp);
        assert_eq!(result, "5.6.7.8".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_xff_no_trusted_proxies() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        // 无 trusted_proxies 时取最左侧（最原始客户端 IP）
        let result = extract_real_ip(direct, Some("1.2.3.4, 10.0.0.1"), None, None, &tp);
        assert_eq!(result, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_xff_with_trusted_proxies() {
        let tp = TrustedProxies::from_config("10.0.0.1");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        // 有 trusted_proxies 时从右往左剥去可信代理 IP
        let result = extract_real_ip(direct, Some("1.2.3.4, 10.0.0.1"), None, None, &tp);
        assert_eq!(result, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_x_real_ip() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(direct, None, Some("1.2.3.4"), None, &tp);
        assert_eq!(result, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_priority_cf_over_xff() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(direct, Some("1.2.3.4"), None, Some("5.6.7.8"), &tp);
        // CF-Connecting-IP 优先于 XFF
        assert_eq!(result, "5.6.7.8".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_invalid_xff_falls_back() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(direct, Some("not-an-ip"), Some("1.2.3.4"), None, &tp);
        // XFF 解析失败，回退到 X-Real-IP
        assert_eq!(result, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_extract_real_ip_ipv6_mapped_ipv4_normalized() {
        let tp = TrustedProxies::from_config("");
        let direct: IpAddr = "10.0.0.1".parse().unwrap();
        let result = extract_real_ip(direct, None, None, Some("::ffff:1.2.3.4"), &tp);
        // IPv6 映射 IPv4 应被规范化为 IPv4
        assert_eq!(result, "1.2.3.4".parse::<IpAddr>().unwrap());
    }
}
