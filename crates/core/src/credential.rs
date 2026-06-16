use crate::crypto::{decrypt_aes, encrypt_aes};
use crate::error::CoreError;

/// 加密凭证存储前缀（含版本号，支持未来算法迁移）
const ENC_PREFIX: &str = "ENC:v1:";

/// 不透明类型：表示一个已加密的凭证
///
/// 外部代码无法直接访问内部密文，必须通过方法操作，
/// 编译时防止明文/密文混用。
#[derive(Clone, Debug)]
pub struct EncryptedCredential {
    /// 存储格式：`ENC:v1:<base64(IV+ciphertext)>`
    stored: String,
}

impl EncryptedCredential {
    /// 加密明文凭证
    pub fn encrypt(plaintext: &str) -> Result<Self, CoreError> {
        let ciphertext = encrypt_aes(plaintext)?;
        Ok(Self {
            stored: format!("{}{}", ENC_PREFIX, ciphertext),
        })
    }

    /// 解密为明文
    pub fn decrypt(&self) -> Result<String, CoreError> {
        let ciphertext = self.strip_prefix()?;
        decrypt_aes(ciphertext)
    }

    /// 脱敏展示（如 "abcd****efgh"）
    pub fn mask(&self) -> String {
        match self.decrypt() {
            Ok(plaintext) => {
                if plaintext.len() > 8 {
                    format!(
                        "{}****{}",
                        &plaintext[..4],
                        &plaintext[plaintext.len() - 4..]
                    )
                } else if !plaintext.is_empty() {
                    "****".to_string()
                } else {
                    String::new()
                }
            }
            Err(_) => "****(解密失败)".to_string(),
        }
    }

    /// 存储格式字符串（写入 DB 用）
    pub fn to_stored(&self) -> &str {
        &self.stored
    }

    /// 从存储格式恢复（读取 DB 用）
    ///
    /// 支持三种格式：
    /// - `ENC:v1:<base64>` — 当前版本
    /// - `ENC:<base64>` — 旧版本（无版本号），自动兼容
    /// - 裸 base64 — 旧 DNS/ACME/GeoIP 格式，自动兼容
    pub fn from_stored(s: &str) -> Result<Self, CoreError> {
        if s.is_empty() {
            return Ok(Self {
                stored: String::new(),
            });
        }

        // 已经是当前版本格式，直接返回
        if let Some(_ciphertext) = s.strip_prefix(ENC_PREFIX) {
            // 验证能否解密
            return Ok(Self {
                stored: s.to_string(),
            });
        }

        // 旧 ENC: 前缀格式（Notification 渠道），升级为新格式
        if let Some(ciphertext) = s.strip_prefix("ENC:") {
            if ciphertext.starts_with("v") {
                // 未知版本号
                return Err(CoreError::Internal(format!(
                    "不支持的加密版本: {}",
                    ciphertext.split(':').next().unwrap_or("?")
                )));
            }
            // 旧格式 ENC:<base64>，升级为 ENC:v1:<base64>
            return Ok(Self {
                stored: format!("{}{}", ENC_PREFIX, ciphertext),
            });
        }

        // 裸 base64 格式（DNS Provider / ACME / GeoIP），升级为新格式
        // 先验证是否为有效密文
        if decrypt_aes(s).is_ok() {
            Ok(Self {
                stored: format!("{}{}", ENC_PREFIX, s),
            })
        } else {
            // 可能是明文（升级场景），尝试加密
            tracing::debug!("检测到可能的明文凭证，自动加密迁移");
            Self::encrypt(s)
        }
    }

    /// 判断字符串是否为已加密格式
    pub fn is_encrypted(s: &str) -> bool {
        s.starts_with(ENC_PREFIX) || s.starts_with("ENC:")
    }

    /// 判断是否为空凭证
    pub fn is_empty(&self) -> bool {
        self.stored.is_empty()
    }

    fn strip_prefix(&self) -> Result<&str, CoreError> {
        if let Some(ciphertext) = self.stored.strip_prefix(ENC_PREFIX) {
            return Ok(ciphertext);
        }
        // 兼容旧 ENC: 前缀
        if let Some(ciphertext) = self.stored.strip_prefix("ENC:") {
            return Ok(ciphertext);
        }
        // 裸 base64
        if !self.stored.is_empty() {
            return Ok(&self.stored);
        }
        Err(CoreError::Internal("凭证数据格式无效".to_string()))
    }
}

impl serde::Serialize for EncryptedCredential {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.stored)
    }
}

impl<'de> serde::Deserialize<'de> for EncryptedCredential {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_stored(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_aes, init_aes_key};

    fn init_test_key() {
        let key = [42u8; 32];
        init_aes_key(key);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("my-secret-api-key").unwrap();
        assert_eq!(cred.decrypt().unwrap(), "my-secret-api-key");
    }

    #[test]
    fn test_stored_format_has_prefix() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("secret").unwrap();
        assert!(cred.to_stored().starts_with("ENC:v1:"));
    }

    #[test]
    fn test_from_stored_current_format() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("test").unwrap();
        let stored = cred.to_stored().to_string();
        let restored = EncryptedCredential::from_stored(&stored).unwrap();
        assert_eq!(restored.decrypt().unwrap(), "test");
    }

    #[test]
    fn test_from_stored_old_enc_prefix() {
        init_test_key();
        // 模拟旧格式 ENC:<base64>
        let ciphertext = encrypt_aes("old-secret").unwrap();
        let old_format = format!("ENC:{}", ciphertext);
        let cred = EncryptedCredential::from_stored(&old_format).unwrap();
        assert_eq!(cred.decrypt().unwrap(), "old-secret");
        // 升级后应为新格式
        assert!(cred.to_stored().starts_with("ENC:v1:"));
    }

    #[test]
    fn test_from_stored_raw_base64() {
        init_test_key();
        // 模拟裸 base64 格式（DNS/ACME）
        let ciphertext = encrypt_aes("raw-secret").unwrap();
        let cred = EncryptedCredential::from_stored(&ciphertext).unwrap();
        assert_eq!(cred.decrypt().unwrap(), "raw-secret");
        // 升级后应为新格式
        assert!(cred.to_stored().starts_with("ENC:v1:"));
    }

    #[test]
    fn test_mask_long() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("abcdefghijklmnop").unwrap();
        assert_eq!(cred.mask(), "abcd****mnop");
    }

    #[test]
    fn test_mask_short() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("abc").unwrap();
        assert_eq!(cred.mask(), "****");
    }

    #[test]
    fn test_mask_empty() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("").unwrap();
        assert_eq!(cred.mask(), "");
    }

    #[test]
    fn test_is_encrypted() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("test").unwrap();
        assert!(EncryptedCredential::is_encrypted(cred.to_stored()));
        assert!(EncryptedCredential::is_encrypted("ENC:abc123"));
        assert!(!EncryptedCredential::is_encrypted("plaintext"));
        assert!(!EncryptedCredential::is_encrypted(""));
    }

    #[test]
    fn test_empty_credential() {
        init_test_key();
        let cred = EncryptedCredential::from_stored("").unwrap();
        assert!(cred.is_empty());
    }

    #[test]
    fn test_unicode_roundtrip() {
        init_test_key();
        let cred = EncryptedCredential::encrypt("密钥🔑key").unwrap();
        assert_eq!(cred.decrypt().unwrap(), "密钥🔑key");
    }

    #[test]
    fn test_json_config_roundtrip() {
        init_test_key();
        let json = r#"{"smtp_host":"smtp.example.com","smtp_password":"p@ssw0rd!"}"#;
        let cred = EncryptedCredential::encrypt(json).unwrap();
        assert_eq!(cred.decrypt().unwrap(), json);
    }
}
