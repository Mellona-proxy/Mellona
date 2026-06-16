use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::time;
use tokio_util::sync::CancellationToken;

const UDP_BUFFER_SIZE: usize = 65535;
const SESSION_TIMEOUT_SECS: u64 = 60;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SESSIONS_PER_RULE: usize = 1000;

struct UdpSession {
    upstream_socket: Arc<UdpSocket>,
    recv_task: tokio::task::JoinHandle<()>,
    last_activity_secs: AtomicU64,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.recv_task.abort();
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub async fn run_udp_forwarder(
    listen_addr: SocketAddr,
    target_addr: SocketAddr,
    cancel: CancellationToken,
    name: String,
) {
    let socket = match UdpSocket::bind(listen_addr).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(name = name, addr = %listen_addr, "UDP 绑定失败: {}", e);
            return;
        }
    };
    let socket = Arc::new(socket);
    tracing::debug!(name = name, addr = %listen_addr, target = %target_addr, "UDP 转发监听已启动");

    let sessions: Arc<DashMap<SocketAddr, Arc<UdpSession>>> = Arc::new(DashMap::new());

    let cleanup_cancel = cancel.clone();
    let cleanup_sessions = sessions.clone();
    let cleanup_name = name.clone();
    let cleanup_handle = tokio::spawn(async move {
        cleanup_expired_sessions(cleanup_sessions, cleanup_cancel, cleanup_name).await;
    });

    let mut buf = vec![0u8; UDP_BUFFER_SIZE];

    loop {
        tokio::select! {
            recv_result = socket.recv_from(&mut buf) => {
                match recv_result {
                    Ok((n, client_addr)) => {
                        let data = buf[..n].to_vec();
                        let sessions = sessions.clone();
                        let socket = socket.clone();
                        let target = target_addr;
                        let name_ref = name.clone();
                        let packet_cancel = cancel.clone();

                        tokio::spawn(async move {
                            handle_udp_packet(
                                &socket,
                                client_addr,
                                &data,
                                target,
                                &sessions,
                                &name_ref,
                                packet_cancel,
                            ).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(name = name, "UDP recv_from 失败: {}", e);
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::debug!(name = name, addr = %listen_addr, "UDP 转发收到停机信号，停止接收");
                break;
            }
        }
    }

    sessions.clear();
    cleanup_handle.abort();
    tracing::debug!(name = name, addr = %listen_addr, "UDP 转发器已退出");
}

async fn handle_udp_packet(
    listener: &Arc<UdpSocket>,
    client_addr: SocketAddr,
    data: &[u8],
    target_addr: SocketAddr,
    sessions: &Arc<DashMap<SocketAddr, Arc<UdpSession>>>,
    name: &str,
    cancel: CancellationToken,
) {
    let session = match get_or_create_session(
        client_addr,
        target_addr,
        listener.clone(),
        sessions,
        name,
        cancel,
    )
    .await
    {
        Some(s) => s,
        None => return,
    };

    session
        .last_activity_secs
        .store(now_secs(), Ordering::Relaxed);

    if let Err(e) = session.upstream_socket.send_to(data, target_addr).await {
        tracing::warn!(
            name = name,
            client = %client_addr,
            target = %target_addr,
            "UDP 发送到后端失败: {}", e
        );
    }
}

async fn get_or_create_session(
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    listener: Arc<UdpSocket>,
    sessions: &Arc<DashMap<SocketAddr, Arc<UdpSession>>>,
    name: &str,
    cancel: CancellationToken,
) -> Option<Arc<UdpSession>> {
    if let Some(session) = sessions.get(&client_addr) {
        return Some(session.clone());
    }

    if sessions.len() >= MAX_SESSIONS_PER_RULE {
        tracing::warn!(
            name = name,
            client = %client_addr,
            current = sessions.len(),
            max = MAX_SESSIONS_PER_RULE,
            "UDP 并发会话数超限，拒绝新会话"
        );
        return None;
    }

    let upstream_socket = match UdpSocket::bind(":::0").await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(name = name, client = %client_addr, "UDP upstream socket bind 失败: {}", e);
            return None;
        }
    };

    let session = Arc::new(UdpSession {
        upstream_socket: upstream_socket.clone(),
        recv_task: tokio::spawn(udp_recv_loop(
            upstream_socket,
            listener,
            client_addr,
            target_addr,
            sessions.clone(),
            name.to_string(),
            cancel,
        )),
        last_activity_secs: AtomicU64::new(now_secs()),
    });

    sessions.insert(client_addr, session.clone());
    Some(session)
}

async fn udp_recv_loop(
    upstream: Arc<UdpSocket>,
    listener: Arc<UdpSocket>,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    sessions: Arc<DashMap<SocketAddr, Arc<UdpSession>>>,
    name: String,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; UDP_BUFFER_SIZE];
    loop {
        tokio::select! {
            recv_result = upstream.recv_from(&mut buf) => {
                match recv_result {
                    Ok((n, _src)) => {
                        if let Err(e) = listener.send_to(&buf[..n], client_addr).await {
                            tracing::warn!(
                                name = name,
                                client = %client_addr,
                                "UDP 回复客户端失败: {}", e
                            );
                        }
                        if let Some(s) = sessions.get(&client_addr) {
                            s.last_activity_secs.store(now_secs(), Ordering::Relaxed);
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            name = name,
                            client = %client_addr,
                            target = %target_addr,
                            "UDP 后台响应任务退出: {}", e
                        );
                        break;
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::debug!(
                    name = name,
                    client = %client_addr,
                    "UDP 会话因停机信号退出"
                );
                break;
            }
        }
    }
}

async fn cleanup_expired_sessions(
    sessions: Arc<DashMap<SocketAddr, Arc<UdpSession>>>,
    cancel: CancellationToken,
    name: String,
) {
    let mut interval = time::interval(CLEANUP_INTERVAL);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let now = now_secs();
                let before = sessions.len();
                sessions.retain(|_addr, session| {
                    let last = session.last_activity_secs.load(Ordering::Relaxed);
                    now.saturating_sub(last) < SESSION_TIMEOUT_SECS
                });
                let removed = before - sessions.len();
                if removed > 0 {
                    tracing::debug!(name = name, removed = removed, remaining = sessions.len(), "UDP 会话清理");
                }
            }
            _ = cancel.cancelled() => {
                break;
            }
        }
    }
}
