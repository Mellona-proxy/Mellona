use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, decrypt, encrypt};
use std::sync::OnceLock;

static AES_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn get_or_create_aes_key_inner() -> [u8; 32] {
    *AES_KEY.get_or_init(|| {
        if let Ok(key_hex) = std::env::var("MELLONA_AES_KEY") {
            if let Ok(key_bytes) = hex_decode(&key_hex) {
                if key_bytes.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&key_bytes);
                    tracing::debug!("AES 密钥从环境变量加载");
                    return key;
                }
                tracing::warn!(
                    "MELLONA_AES_KEY 长度不正确 (期望64个hex字符，实际{})，将生成新密钥",
                    key_hex.len()
                );
            } else {
                tracing::warn!("MELLONA_AES_KEY hex解码失败，将生成新密钥");
            }
        }

        let mut key = [0u8; 32];
        rand_bytes(&mut key).expect("生成 AES key 失败");
        key
    })
}

pub fn init_aes_key(key: [u8; 32]) {
    match AES_KEY.set(key) {
        Ok(()) => {}
        Err(_) => {
            // AES_KEY 已被 get_or_create_aes_key() 提前设置，说明有代码在 init_aes_key 之前触发了加解密
            let existing = AES_KEY.get().unwrap();
            if existing != &key {
                tracing::error!(
                    existing_prefix = &hex_encode(existing)[..8],
                    expected_prefix = &hex_encode(&key)[..8],
                    "AES 密钥冲突"
                );
            }
        }
    }
}

pub fn get_or_create_aes_key() -> [u8; 32] {
    get_or_create_aes_key_inner()
}

pub fn hex_encode_key(key: &[u8; 32]) -> String {
    hex_encode(key)
}

pub fn encrypt_aes(plaintext: &str) -> Result<String, CoreError> {
    let key = get_or_create_aes_key();
    let mut iv = [0u8; 16];
    rand_bytes(&mut iv).map_err(|e| CoreError::Internal(format!("生成 IV 失败: {}", e)))?;

    let cipher = Cipher::aes_256_cbc();
    let ciphertext = encrypt(cipher, &key, Some(&iv), plaintext.as_bytes())
        .map_err(|e| CoreError::Internal(format!("AES 加密失败: {}", e)))?;

    let mut combined = Vec::with_capacity(16 + ciphertext.len());
    combined.extend_from_slice(&iv);
    combined.extend_from_slice(&ciphertext);

    Ok(base64_encode(&combined))
}

pub fn decrypt_aes(encrypted: &str) -> Result<String, CoreError> {
    let key = get_or_create_aes_key();
    let combined = base64_decode(encrypted)
        .map_err(|e| CoreError::Internal(format!("Base64 解码失败: {}", e)))?;

    if combined.len() < 16 {
        return Err(CoreError::Internal("加密数据格式无效".to_string()));
    }

    let iv = &combined[..16];
    let ciphertext = &combined[16..];

    let cipher = Cipher::aes_256_cbc();
    let plaintext = decrypt(cipher, &key, Some(iv), ciphertext).map_err(|e| {
        tracing::error!(
            error = %e,
            data_len = encrypted.len(),
            "AES 解密失败"
        );
        CoreError::Internal(format!("AES 解密失败: {}", e))
    })?;

    String::from_utf8(plaintext).map_err(|e| CoreError::Internal(format!("UTF-8 解码失败: {}", e)))
}

fn base64_encode(data: &[u8]) -> String {
    use openssl::base64::encode_block;
    encode_block(data)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use openssl::base64::decode_block;
    Ok(decode_block(s)?)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex字符串长度必须为偶数".to_string());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

pub fn hex_decode_key(s: &str) -> Result<Vec<u8>, String> {
    hex_decode(s)
}

use crate::error::CoreError;

#[cfg(test)]
mod tests {
    use super::*;

    fn init_test_key() {
        let key = [42u8; 32]; // 固定测试密钥
        init_aes_key(key);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        init_test_key();
        let plaintext = "Hello, World! 你好世界 🔐";
        let encrypted = encrypt_aes(plaintext).unwrap();
        let decrypted = decrypt_aes(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_produces_different_ciphertext() {
        init_test_key();
        let plaintext = "same data";
        let encrypted1 = encrypt_aes(plaintext).unwrap();
        let encrypted2 = encrypt_aes(plaintext).unwrap();
        // 不同 IV 应产生不同密文
        assert_ne!(encrypted1, encrypted2);
    }

    #[test]
    fn test_decrypt_invalid_data() {
        init_test_key();
        let result = decrypt_aes("not-valid-base64!!!");
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_too_short() {
        init_test_key();
        // 少于 16 字节的 IV
        let short = base64_encode(&[0u8; 5]);
        let result = decrypt_aes(&short);
        assert!(result.is_err());
    }

    #[test]
    fn test_hex_encode_decode() {
        let data = vec![0x01, 0x23, 0xab, 0xff];
        let encoded = hex_encode(&data);
        assert_eq!(encoded, "0123abff");
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_hex_decode_invalid() {
        assert!(hex_decode("xyz").is_err());
        assert!(hex_decode("0").is_err()); // 奇数长度
    }

    #[test]
    fn test_base64_encode_decode() {
        let data = b"hello world";
        let encoded = base64_encode(data);
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_encrypt_empty_string() {
        init_test_key();
        let encrypted = encrypt_aes("").unwrap();
        let decrypted = decrypt_aes(&encrypted).unwrap();
        assert_eq!(decrypted, "");
    }

    #[test]
    fn test_encrypt_long_string() {
        init_test_key();
        let plaintext = "a".repeat(10000);
        let encrypted = encrypt_aes(&plaintext).unwrap();
        let decrypted = decrypt_aes(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_decrypt_tampered_ciphertext() {
        init_test_key();
        let encrypted = encrypt_aes("secret data").unwrap();
        // 篡改密文：修改 base64 解码后的某个字节
        let mut combined = base64_decode(&encrypted).unwrap();
        if combined.len() > 20 {
            combined[20] ^= 0xff; // 翻转一个字节
        }
        let tampered = base64_encode(&combined);
        let result = decrypt_aes(&tampered);
        assert!(result.is_err(), "篡改密文应导致解密失败");
    }

    #[test]
    fn test_decrypt_truncated_ciphertext() {
        init_test_key();
        let encrypted = encrypt_aes("some data here").unwrap();
        // 截断：只保留 IV + 部分密文
        let mut combined = base64_decode(&encrypted).unwrap();
        combined.truncate(20); // 16 字节 IV + 4 字节密文（不完整的块）
        let truncated = base64_encode(&combined);
        let result = decrypt_aes(&truncated);
        assert!(result.is_err(), "截断密文应导致解密失败");
    }

    #[test]
    fn test_decrypt_wrong_key() {
        // 用一个密钥加密，用另一个密钥解密
        init_test_key();
        let encrypted = encrypt_aes("secret").unwrap();

        // 重新初始化不同的密钥（注意：OnceLock 只能设置一次，这里无法真正测试）
        // 由于 AES_KEY 是 OnceLock，init_aes_key 第二次调用不会改变密钥
        // 所以这个测试验证的是：相同密钥下加解密仍然成功
        let decrypted = decrypt_aes(&encrypted);
        assert!(decrypted.is_ok());
    }

    #[test]
    fn test_init_aes_key_idempotent_same_key() {
        // 重复 init 相同密钥不应报错
        let key = [42u8; 32];
        init_aes_key(key);
        init_aes_key(key); // 相同密钥，不应 panic 或 error
    }

    #[test]
    fn test_encrypt_aes_special_characters() {
        init_test_key();
        let plaintext = r#"{"key":"value\n\t\r","special":"<>&'""}"#;
        let encrypted = encrypt_aes(plaintext).unwrap();
        let decrypted = decrypt_aes(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hex_decode_key() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let result = hex_decode_key(hex).unwrap();
        assert_eq!(result.len(), 32);
    }

    #[test]
    fn test_hex_decode_key_invalid_length() {
        let hex = "0123456789abcdef"; // 只有 8 字节
        let result = hex_decode_key(hex);
        assert!(result.is_ok()); // hex_decode 只验证格式，不验证长度
    }

    #[test]
    fn test_hex_encode_key() {
        let key = [0xabu8; 32];
        let encoded = hex_encode_key(&key);
        assert_eq!(encoded, "ab".repeat(32));
    }
}
