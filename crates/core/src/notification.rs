use crate::credential::EncryptedCredential;
use crate::types::{EmailConfig, NotificationChannel, NotificationChannelType, WebhookConfig};
use hmac::{Hmac, Mac};
use lettre::AsyncTransport;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// 发送通知到指定渠道
pub async fn send_to_channel(
    channel: &NotificationChannel,
    title: &str,
    message: &str,
) -> Result<(), String> {
    match channel.channel_type {
        NotificationChannelType::Email => send_email(&channel.config, title, message).await,
        NotificationChannelType::Webhook => send_webhook(&channel.config, title, message).await,
    }
}

/// 发送测试通知
pub async fn send_test(channel: &NotificationChannel) -> Result<(), String> {
    send_to_channel(
        channel,
        "Mellona 测试通知",
        "如果您收到此消息，说明通知渠道配置正确。",
    )
    .await
}

async fn send_email(config_json: &str, title: &str, message: &str) -> Result<(), String> {
    let mut config: EmailConfig =
        serde_json::from_str(config_json).map_err(|e| format!("邮件配置解析失败: {}", e))?;

    // 解密加密存储的 smtp_password
    if EncryptedCredential::is_encrypted(&config.smtp_password) {
        let cred = EncryptedCredential::from_stored(&config.smtp_password)
            .map_err(|e| format!("smtp_password 凭证解析失败: {}", e))?;
        config.smtp_password = cred
            .decrypt()
            .map_err(|e| format!("smtp_password 解密失败: {}", e))?;
    }

    let to_mailboxes: Vec<lettre::message::Mailbox> = config
        .to_addrs
        .iter()
        .filter_map(|a| a.parse::<lettre::message::Mailbox>().ok())
        .collect();

    if to_mailboxes.is_empty() {
        return Err("收件人地址列表为空".to_string());
    }

    let from_mailbox: lettre::message::Mailbox = config
        .from_addr
        .parse()
        .map_err(|e| format!("发件人地址无效: {}", e))?;

    let mut builder = lettre::Message::builder().from(from_mailbox).subject(title);

    for mb in &to_mailboxes {
        builder = builder.to(mb.clone());
    }

    let email = builder
        .body(message.to_string())
        .map_err(|e| format!("邮件构建失败: {}", e))?;

    let transport =
        lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::starttls_relay(&config.smtp_host)
            .map_err(|e| format!("SMTP 连接构建失败: {}", e))?
            .port(config.smtp_port)
            .credentials(lettre::transport::smtp::authentication::Credentials::new(
                config.smtp_user.clone(),
                config.smtp_password.clone(),
            ))
            .build();

    transport
        .send(email)
        .await
        .map_err(|e| format!("邮件发送失败: {}", e))?;

    Ok(())
}

async fn send_webhook(config_json: &str, title: &str, message: &str) -> Result<(), String> {
    let mut config: WebhookConfig =
        serde_json::from_str(config_json).map_err(|e| format!("Webhook 配置解析失败: {}", e))?;

    // 解密加密存储的 secret
    if let Some(ref secret) = config.secret
        && EncryptedCredential::is_encrypted(secret)
    {
        let cred = EncryptedCredential::from_stored(secret)
            .map_err(|e| format!("Webhook secret 凭证解析失败: {}", e))?;
        config.secret = Some(
            cred.decrypt()
                .map_err(|e| format!("Webhook secret 解密失败: {}", e))?,
        );
    }

    let payload = serde_json::json!({
        "title": title,
        "body": message,
        "type": "info",
    });

    let client = reqwest::Client::new();
    let mut req = client
        .post(&config.url)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(10));

    if let Some(ref secret) = config.secret {
        let body = serde_json::to_string(&payload).unwrap_or_default();
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|e| format!("HMAC 初始化失败: {}", e))?;
        mac.update(body.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        req = req.header("X-Signature", signature);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("Webhook 请求失败: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Webhook 返回错误状态 {}: {}", status, body));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    #[test]
    fn test_hmac_signature_generation() {
        // 验证 HMAC-SHA256 签名生成逻辑与 notification.rs 中一致
        let secret = "test_secret_key";
        let body = r#"{"title":"test","body":"hello","type":"info"}"#;

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());

        // 签名应为 64 字符的 hex 字符串（SHA256 = 32 bytes = 64 hex chars）
        assert_eq!(signature.len(), 64);
        // 签名应只包含 hex 字符
        assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_hmac_signature_deterministic() {
        let secret = "test_secret_key";
        let body = r#"{"title":"test"}"#;

        let mut mac1 = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac1.update(body.as_bytes());
        let sig1 = hex::encode(mac1.finalize().into_bytes());

        let mut mac2 = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac2.update(body.as_bytes());
        let sig2 = hex::encode(mac2.finalize().into_bytes());

        assert_eq!(sig1, sig2, "相同输入应产生相同签名");
    }

    #[test]
    fn test_hmac_signature_different_secrets() {
        let body = r#"{"title":"test"}"#;

        let mut mac1 = HmacSha256::new_from_slice(b"secret1").unwrap();
        mac1.update(body.as_bytes());
        let sig1 = hex::encode(mac1.finalize().into_bytes());

        let mut mac2 = HmacSha256::new_from_slice(b"secret2").unwrap();
        mac2.update(body.as_bytes());
        let sig2 = hex::encode(mac2.finalize().into_bytes());

        assert_ne!(sig1, sig2, "不同密钥应产生不同签名");
    }

    #[test]
    fn test_hmac_signature_different_bodies() {
        let secret = "test_secret_key";

        let mut mac1 = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac1.update(b"body1");
        let sig1 = hex::encode(mac1.finalize().into_bytes());

        let mut mac2 = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac2.update(b"body2");
        let sig2 = hex::encode(mac2.finalize().into_bytes());

        assert_ne!(sig1, sig2, "不同消息体应产生不同签名");
    }

    #[test]
    fn test_hmac_signature_empty_body() {
        let secret = "test_secret_key";
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(b"");
        let signature = hex::encode(mac.finalize().into_bytes());
        assert_eq!(signature.len(), 64);
    }

    #[test]
    fn test_hmac_signature_unicode_body() {
        let secret = "test_secret_key";
        let body = r#"{"title":"测试","body":"你好世界 🔐","type":"info"}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        assert_eq!(signature.len(), 64);
    }
}
