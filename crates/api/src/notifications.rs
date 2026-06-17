use mellona_core::notification;
use mellona_core::types::NotificationChannel;

/// 发送测试通知（不经过防抖）
pub async fn send_test_notification(channel: &NotificationChannel) -> Result<(), String> {
    notification::send_test(channel).await
}
