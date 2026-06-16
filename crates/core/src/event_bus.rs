use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::broadcast;

/// 系统事件
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    /// 事件类型（与审计日志 action 对应，如 "cert_expiring", "canary_rollback"）
    pub event_type: String,
    /// 事件目标（域名/目标标识）
    pub target: String,
    /// 事件详情
    pub detail: String,
    /// 操作者 IP（用于审计日志）
    pub ip: String,
    /// 事件时间
    pub timestamp: String,
    /// 幂等键：{event_type}:{target}:{5min_bucket}
    pub idempotency_key: String,
}

impl Event {
    pub fn new(event_type: &str, target: &str, detail: &str) -> Self {
        Self::with_ip(event_type, target, detail, "")
    }

    pub fn with_ip(event_type: &str, target: &str, detail: &str, ip: &str) -> Self {
        let now = Utc::now();
        let bucket = now.timestamp() / 300; // 5 分钟分桶
        Self {
            event_type: event_type.to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
            ip: ip.to_string(),
            timestamp: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            idempotency_key: format!("{}:{}:{}", event_type, target, bucket),
        }
    }
}

/// 全局事件总线：基于 tokio::broadcast 实现 fan-out
///
/// 生产者调用 emit() 发射事件，所有订阅者（审计日志、通知队列、未来 WebSocket 等）都能收到。
/// broadcast 支持 lagging：如果消费者处理慢，最老的消息会被丢弃，不会阻塞生产者。
pub struct EventBus {
    tx: broadcast::Sender<Event>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity);
        Self { tx }
    }

    /// 发射事件（非阻塞，所有订阅者都会收到）
    pub fn emit(&self, event: Event) {
        // broadcast::send 返回 Err 表示没有订阅者，这是正常的（启动时可能还没有消费者）
        // 返回 Err(ErrSkipped(n)) 表示有 n 个消费者 lagging，也是可接受的
        if let Err(e) = self.tx.send(event) {
            tracing::debug!("EventBus emit: no active subscribers or lagging ({})", e);
        }
    }

    /// 订阅事件
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}

pub type EventBusRef = Arc<EventBus>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_new() {
        let event = Event::new(
            "cert_expiring",
            "example.com",
            "Certificate expires in 7 days",
        );
        assert_eq!(event.event_type, "cert_expiring");
        assert_eq!(event.target, "example.com");
        assert_eq!(event.detail, "Certificate expires in 7 days");
        assert_eq!(event.ip, "");
        assert!(!event.timestamp.is_empty());
        assert!(!event.idempotency_key.is_empty());
    }

    #[test]
    fn test_event_with_ip() {
        let event = Event::with_ip("cert_expiring", "example.com", "detail", "1.2.3.4");
        assert_eq!(event.ip, "1.2.3.4");
    }

    #[test]
    fn test_event_idempotency_key_format() {
        let event = Event::new("cert_expiring", "example.com", "detail");
        // 幂等键格式：{event_type}:{target}:{5min_bucket}
        let parts: Vec<&str> = event.idempotency_key.split(':').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "cert_expiring");
        assert_eq!(parts[1], "example.com");
        // 第三部分是 5 分钟分桶的数字
        let bucket: i64 = parts[2].parse().unwrap();
        assert!(bucket > 0);
    }

    #[test]
    fn test_event_idempotency_key_same_bucket() {
        // 同一秒创建的两个事件应有相同的幂等键（同一 5 分钟桶内）
        let event1 = Event::new("test_type", "test_target", "detail1");
        let event2 = Event::new("test_type", "test_target", "detail2");
        assert_eq!(event1.idempotency_key, event2.idempotency_key);
    }

    #[test]
    fn test_event_idempotency_key_different_type() {
        let event1 = Event::new("type_a", "target", "detail");
        let event2 = Event::new("type_b", "target", "detail");
        assert_ne!(event1.idempotency_key, event2.idempotency_key);
    }

    #[test]
    fn test_event_idempotency_key_different_target() {
        let event1 = Event::new("type", "target_a", "detail");
        let event2 = Event::new("type", "target_b", "detail");
        assert_ne!(event1.idempotency_key, event2.idempotency_key);
    }

    #[test]
    fn test_event_bus_emit_no_subscribers() {
        let bus = EventBus::new(100);
        // 无订阅者时 emit 不应 panic
        let event = Event::new("test", "target", "detail");
        bus.emit(event);
    }

    #[tokio::test]
    async fn test_event_bus_emit_and_subscribe() {
        let bus = EventBus::new(100);
        let mut rx = bus.subscribe();

        let event = Event::new("test_type", "test_target", "test_detail");
        bus.emit(event);

        let received = rx.try_recv().unwrap();
        assert_eq!(received.event_type, "test_type");
        assert_eq!(received.target, "test_target");
        assert_eq!(received.detail, "test_detail");
    }

    #[tokio::test]
    async fn test_event_bus_multiple_subscribers() {
        let bus = EventBus::new(100);
        let mut rx1 = bus.subscribe();
        let mut rx2 = bus.subscribe();

        let event = Event::new("test", "target", "detail");
        bus.emit(event);

        let r1 = rx1.try_recv().unwrap();
        let r2 = rx2.try_recv().unwrap();
        assert_eq!(r1.event_type, "test");
        assert_eq!(r2.event_type, "test");
    }

    #[tokio::test]
    async fn test_event_bus_lagging() {
        // 小容量总线，消费者 lagging 时旧消息被丢弃
        let bus = EventBus::new(2);
        let mut rx = bus.subscribe();

        // 发送 5 个事件，容量只有 2
        for i in 0..5 {
            bus.emit(Event::new("test", &format!("target_{}", i), "detail"));
        }

        // 消费者应只收到最新的 2 个（lagging 导致旧消息被丢弃）
        let mut received = Vec::new();
        while let Ok(event) = rx.try_recv() {
            received.push(event.target);
        }
        assert!(
            received.len() <= 2,
            "lagging 消费者应只收到最新消息，实际收到 {}",
            received.len()
        );
    }

    #[test]
    fn test_event_bus_new() {
        let bus = EventBus::new(1000);
        // 验证总线创建成功，可以订阅
        let _rx = bus.subscribe();
    }
}
