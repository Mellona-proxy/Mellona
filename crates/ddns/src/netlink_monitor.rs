//! Linux Netlink 实时网卡 IP 变化监听
//!
//! 通过 rtnetlink 监听 RTM_NEWADDR / RTM_DELADDR 事件，
//! 当检测到 IP 地址变化时，通过 channel 通知 DDNS runner 立即触发检查。
//! 仅在 Linux 上编译，且仅在有启用的 interface 类型 DDNS 任务时启动。

#[cfg(target_os = "linux")]
use std::collections::HashSet;

#[cfg(target_os = "linux")]
use futures::StreamExt;

/// IP 变化事件
#[derive(Debug, Clone)]
pub struct IpChangeEvent {
    /// 发生变化的网卡接口索引
    pub interface_index: u32,
    /// 变化的 IP 地址族（4 或 6）
    pub family: u8,
}

/// 启动 Netlink 监听任务（仅 Linux）
///
/// 返回一个 receiver，当检测到 IP 变化时会收到通知。
/// 当 cancel 被取消时，监听任务自动退出。
#[cfg(target_os = "linux")]
pub fn start_netlink_monitor(
    cancel: tokio_util::sync::CancellationToken,
) -> tokio::sync::mpsc::Receiver<IpChangeEvent> {
    let (tx, rx) = tokio::sync::mpsc::channel(16);

    tokio::spawn(async move {
        match run_netlink_listener(cancel, tx).await {
            Ok(()) => tracing::debug!("Netlink IP 监听任务正常退出"),
            Err(e) => tracing::warn!(error = %e, "Netlink IP 监听任务异常退出"),
        }
    });

    rx
}

#[cfg(target_os = "linux")]
async fn run_netlink_listener(
    cancel: tokio_util::sync::CancellationToken,
    tx: tokio::sync::mpsc::Sender<IpChangeEvent>,
) -> Result<(), String> {
    use rtnetlink::MulticastGroup;

    // 使用 new_multicast_connection 直接订阅组播，等同于 `ip monitor`
    let groups = &[MulticastGroup::Ipv4Ifaddr, MulticastGroup::Ipv6Ifaddr];

    let (connection, _handle, mut messages) = rtnetlink::new_multicast_connection(groups)
        .map_err(|e| format!("创建 Netlink 组播连接失败: {}", e))?;

    // 连接任务需要在后台运行
    tokio::spawn(connection);

    tracing::info!("Netlink IP 变化监听已启动（IPv4 + IPv6）");

    // 用于去重：短时间内同一接口可能收到多个事件
    let mut recent_events: HashSet<(u32, u8)> = HashSet::new();

    loop {
        tokio::select! {
            msg = messages.next() => {
                match msg {
                    Some((netlink_msg, _addr)) => {
                        if let Some(event) = parse_addr_message(&netlink_msg) {
                            let key = (event.interface_index, event.family);
                            if recent_events.insert(key) {
                                tracing::debug!(
                                    ifindex = event.interface_index,
                                    family = event.family,
                                    "Netlink 检测到 IP 地址变化"
                                );
                                if tx.send(event).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        tracing::debug!("Netlink 消息流结束");
                        break;
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::debug!("Netlink 监听收到停机信号");
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                // 定期清理去重集合，避免内存增长
                recent_events.clear();
            }
        }
    }

    Ok(())
}

/// 解析 Netlink 地址变更消息
#[cfg(target_os = "linux")]
fn parse_addr_message(
    netlink_msg: &netlink_packet_core::NetlinkMessage<rtnetlink::packet_route::RouteNetlinkMessage>,
) -> Option<IpChangeEvent> {
    use netlink_packet_core::NetlinkPayload;
    use rtnetlink::packet_route::RouteNetlinkMessage;

    match &netlink_msg.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr_msg))
        | NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelAddress(addr_msg)) => {
            use rtnetlink::packet_route::AddressFamily;
            let ip_family = match addr_msg.header.family {
                AddressFamily::Inet => 4,
                AddressFamily::Inet6 => 6,
                _ => return None,
            };
            Some(IpChangeEvent {
                interface_index: addr_msg.header.index as u32,
                family: ip_family,
            })
        }
        _ => None,
    }
}

/// 非 Linux 平台的空实现
#[cfg(not(target_os = "linux"))]
pub fn start_netlink_monitor(
    _cancel: tokio_util::sync::CancellationToken,
) -> tokio::sync::mpsc::Receiver<IpChangeEvent> {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    rx
}
