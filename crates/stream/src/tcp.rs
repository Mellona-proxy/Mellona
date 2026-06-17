use mellona_core::types::StreamEntry;
use openssl::ssl::{Ssl, SslAcceptor, SslContext, SslFiletype, SslMethod};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io;
use tokio::net::{TcpListener, TcpStream};
use tokio_openssl::SslStream;
use tokio_util::sync::CancellationToken;

const MAX_CONNECTIONS_PER_RULE: u64 = 1000;

pub fn build_tls_context(cert_path: &str, key_path: &str) -> Result<Arc<SslContext>, String> {
    let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls())
        .map_err(|e| format!("创建 SslContext 失败: {}", e))?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .map_err(|e| format!("加载私钥失败: {}", e))?;
    builder
        .set_certificate_chain_file(cert_path)
        .map_err(|e| format!("加载证书链失败: {}", e))?;
    builder
        .check_private_key()
        .map_err(|e| format!("私钥验证失败: {}", e))?;
    Ok(Arc::new(builder.build().into_context()))
}

fn is_transient_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
    )
}

async fn relay_bidirectional<C>(
    client_stream: C,
    upstream_stream: TcpStream,
    name: &str,
    client_addr: SocketAddr,
    mode_label: &str,
    cancel: CancellationToken,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = io::split(client_stream);
    let (mut upstream_read, mut upstream_write) = io::split(upstream_stream);

    let client_to_upstream = io::copy(&mut client_read, &mut upstream_write);
    let upstream_to_client = io::copy(&mut upstream_read, &mut client_write);

    tokio::select! {
        result = async { tokio::try_join!(client_to_upstream, upstream_to_client) } => {
            match result {
                Ok((c2u, u2c)) => {
                    tracing::debug!(
                        name = name,
                        client = %client_addr,
                        c2u = c2u,
                        u2c = u2c,
                        "TCP {} 连接正常关闭",
                        mode_label
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        name = name,
                        client = %client_addr,
                        "TCP {} 连接断开: {}",
                        mode_label,
                        e
                    );
                }
            }
        }
        _ = cancel.cancelled() => {
            tracing::debug!(
                name = name,
                client = %client_addr,
                "TCP {} 连接因停机信号被强制关闭",
                mode_label
            );
        }
    }
}

pub async fn run_tcp_forwarder(
    entry: StreamEntry,
    tls_ctx: Option<Arc<SslContext>>,
    cancel: CancellationToken,
) {
    let listen_addr: SocketAddr = match format!(":::{}", entry.listen_port).parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(
                name = entry.name,
                port = entry.listen_port,
                "监听地址解析失败: {}",
                e
            );
            return;
        }
    };

    let target_addr: SocketAddr =
        match format!("{}:{}", entry.target_addr, entry.target_port).parse() {
            Ok(a) => a,
            Err(e) => {
                tracing::error!(
                    name = entry.name,
                    target = format!("{}:{}", entry.target_addr, entry.target_port),
                    "目标地址解析失败: {}",
                    e
                );
                return;
            }
        };

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(name = entry.name, addr = %listen_addr, "TCP 绑定失败: {}", e);
            return;
        }
    };

    let mode_desc = if tls_ctx.is_some() {
        "TLS终止"
    } else {
        "明文"
    };
    tracing::debug!(
        name = entry.name,
        addr = %listen_addr,
        target = %target_addr,
        mode = mode_desc,
        "TCP 转发监听已启动"
    );

    let active_conns: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));

    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((client_stream, client_addr)) => {
                        let current = active_conns.fetch_add(1, Ordering::Relaxed) + 1;
                        if current > MAX_CONNECTIONS_PER_RULE {
                            active_conns.fetch_sub(1, Ordering::Relaxed);
                            tracing::warn!(
                                name = entry.name,
                                client = %client_addr,
                                current = current,
                                max = MAX_CONNECTIONS_PER_RULE,
                                "TCP 并发连接数超限，拒绝新连接"
                            );
                            continue;
                        }
                        let target = target_addr;
                        let name = entry.name.clone();
                        let ctx = tls_ctx.clone();
                        let conn_cancel = cancel.clone();
                        let counter = active_conns.clone();
                        tokio::spawn(async move {
                            handle_tcp_connection(client_stream, client_addr, target, &name, ctx, conn_cancel).await;
                            counter.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(e) => {
                        if is_transient_error(&e) {
                            tracing::warn!(name = entry.name, "TCP accept 临时错误: {}", e);
                            continue;
                        }
                        tracing::error!(name = entry.name, "TCP accept 致命错误: {}", e);
                        return;
                    }
                }
            }
            _ = cancel.cancelled() => {
                tracing::debug!(name = entry.name, addr = %listen_addr, "TCP 转发收到停机信号，停止接受新连接");
                break;
            }
        }
    }

    // listener drop 后端口释放，等待已有连接自然关闭
    drop(listener);
    let remaining = active_conns.load(Ordering::Relaxed);
    if remaining > 0 {
        tracing::debug!(
            name = entry.name,
            remaining = remaining,
            "等待已有 TCP 连接关闭..."
        );
        // 轮询等待活跃连接归零，最多等 30 秒
        let wait_start = std::time::Instant::now();
        loop {
            if active_conns.load(Ordering::Relaxed) == 0 {
                break;
            }
            if wait_start.elapsed() > std::time::Duration::from_secs(30) {
                tracing::warn!(
                    name = entry.name,
                    remaining = active_conns.load(Ordering::Relaxed),
                    "等待超时，强制退出"
                );
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    tracing::debug!(name = entry.name, addr = %listen_addr, "TCP 转发器已退出");
}

async fn handle_tcp_connection(
    client_stream: TcpStream,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    name: &str,
    tls_ctx: Option<Arc<SslContext>>,
    cancel: CancellationToken,
) {
    let upstream_stream = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(target_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::warn!(
                name = name,
                client = %client_addr,
                target = %target_addr,
                "TCP 连接后端失败: {}", e
            );
            return;
        }
        Err(_) => {
            tracing::warn!(
                name = name,
                client = %client_addr,
                target = %target_addr,
                "TCP 连接后端超时"
            );
            return;
        }
    };

    tracing::debug!(
        name = name,
        client = %client_addr,
        target = %target_addr,
        "TCP 连接已建立"
    );

    match tls_ctx {
        Some(ctx) => {
            let ssl = match Ssl::new(&ctx) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(name = name, client = %client_addr, "创建 Ssl 失败: {}", e);
                    return;
                }
            };

            let mut tls_stream = match SslStream::new(ssl, client_stream) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(name = name, client = %client_addr, "SslStream 创建失败: {}", e);
                    return;
                }
            };

            if let Err(e) = std::pin::Pin::new(&mut tls_stream).accept().await {
                tracing::warn!(name = name, client = %client_addr, "TLS 握手失败: {}", e);
                return;
            }

            relay_bidirectional(
                tls_stream,
                upstream_stream,
                name,
                client_addr,
                "TLS",
                cancel,
            )
            .await;
        }
        None => {
            relay_bidirectional(
                client_stream,
                upstream_stream,
                name,
                client_addr,
                "明文",
                cancel,
            )
            .await;
        }
    }
}
