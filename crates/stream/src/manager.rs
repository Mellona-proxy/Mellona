use mellona_core::SharedState;
use mellona_core::types::StreamEntry;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub struct StreamManager {
    shared: Arc<SharedState>,
}

impl StreamManager {
    pub fn new(shared: Arc<SharedState>) -> Self {
        Self { shared }
    }

    pub async fn start(&self) {
        let entries: Vec<StreamEntry> = self
            .shared
            .streams
            .iter()
            .filter(|e| e.value().enabled)
            .map(|e| e.value().clone())
            .collect();

        for entry in entries {
            self.spawn_stream_task(entry);
        }

        tracing::debug!(
            count = self.shared.stream_handles.len(),
            "Stream 管理器启动完成"
        );
    }

    pub fn spawn_stream_task(&self, entry: StreamEntry) {
        if !entry.enabled {
            tracing::debug!(name = entry.name, "Stream 规则已禁用，跳过启动");
            return;
        }

        let name = entry.name.clone();
        let protocol = entry.protocol.to_lowercase();
        let cancel = CancellationToken::new();
        let tls_enabled = entry.tls_enabled;
        let tls_mode = entry.tls_mode.clone();

        let tls_ctx = if entry.tls_enabled && entry.tls_mode == "termination" {
            match (&entry.cert_path, &entry.key_path) {
                (Some(cp), Some(kp)) => match crate::tcp::build_tls_context(cp, kp) {
                    Ok(ctx) => Some(ctx),
                    Err(e) => {
                        tracing::error!(name = name, "TLS 配置失败: {}", e);
                        return;
                    }
                },
                _ => {
                    tracing::error!(name = name, "TLS 终止模式需要证书路径");
                    return;
                }
            }
        } else {
            None
        };

        let listen_port = entry.listen_port;
        let target_addr = entry.target_addr.clone();
        let target_port = entry.target_port;
        let has_tls = tls_ctx.is_some();

        let cancel_clone = cancel.clone();
        let handle = match protocol.as_str() {
            "tcp" => tokio::spawn(crate::tcp::run_tcp_forwarder(entry, tls_ctx, cancel_clone)),
            "udp" => tokio::spawn(crate::udp::run_udp_forwarder(
                format!(":::{}", listen_port)
                    .parse()
                    .unwrap_or_else(|_| format!(":::{}", listen_port).parse().unwrap()),
                format!("{}:{}", target_addr, target_port)
                    .parse()
                    .unwrap_or_else(|_| {
                        format!("{}:{}", target_addr, target_port).parse().unwrap()
                    }),
                cancel_clone,
                name.clone(),
            )),
            _ => {
                tracing::error!(name = name, protocol = protocol, "不支持的协议类型");
                return;
            }
        };

        self.shared
            .stream_handles
            .insert(name.clone(), (cancel, handle));
        let mode = if has_tls {
            "TLS终止"
        } else if tls_enabled && tls_mode == "passthrough" {
            "TLS透传"
        } else {
            "明文"
        };
        tracing::debug!(
            name = name,
            protocol = protocol,
            listen = listen_port,
            target = format!("{}:{}", target_addr, target_port),
            mode = mode,
            "Stream 转发任务已启动"
        );
    }

    pub async fn stop_stream(&self, name: &str) -> bool {
        if let Some((_key, (cancel, handle))) = self.shared.stream_handles.remove(name) {
            // 先通过 CancellationToken 通知任务优雅退出
            cancel.cancel();
            // 等待任务完成（TCP: 等已有连接自然关闭；UDP: 等 sessions 清理）
            let _ = handle.await;
            tracing::debug!(name = name, "Stream 转发任务已停止");
            true
        } else {
            tracing::warn!(name = name, "Stream 转发任务未找到");
            false
        }
    }

    pub async fn restart_stream(&self, entry: StreamEntry) {
        let name = entry.name.clone();
        if let Some((_key, (cancel, handle))) = self.shared.stream_handles.remove(&name) {
            cancel.cancel();
            let _ = handle.await;
            tracing::debug!(name = name, "Stream 转发任务已停止（重启中）");
        }
        if entry.enabled {
            self.spawn_stream_task(entry);
        }
    }
}
