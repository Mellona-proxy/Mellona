use instant_acme::{Account, NewAccount, RevocationReason, RevocationRequest};
use mellona_db::SqlitePool;
use rustls_pki_types::CertificateDer;

pub fn resolve_ca_url(ca: &str) -> &'static str {
    match ca {
        "zerossl" => "https://acme.zerossl.com/v2/DV90",
        _ => "https://acme-v02.api.letsencrypt.org/directory",
    }
}

pub async fn get_or_create_account(
    email: &str,
    ca_url: &str,
    pool: &SqlitePool,
) -> Result<Account, String> {
    if let Ok(Some(creds_json)) =
        mellona_db::dao::acme_accounts_dao::get_credentials(pool, email, ca_url).await
    {
        if !creds_json.is_empty() {
            let creds: instant_acme::AccountCredentials = serde_json::from_str(&creds_json)
                .map_err(|e| format!("解析账户凭证失败: {}", e))?;
            let account = Account::builder()
                .map_err(|e| format!("创建builder失败: {}", e))?
                .from_credentials(creds)
                .await
                .map_err(|e| format!("恢复账户失败: {}", e))?;
            tracing::debug!(email = email, ca_url = ca_url, "ACME 账户从数据库恢复");
            return Ok(account);
        }
        tracing::warn!(
            email = email,
            ca_url = ca_url,
            "ACME 账户凭证为空，将重新创建"
        );
    }

    let (account, creds) = Account::builder()
        .map_err(|e| format!("创建builder失败: {}", e))?
        .create(
            &NewAccount {
                contact: &[&format!("mailto:{}", email)],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            ca_url.to_owned(),
            None,
        )
        .await
        .map_err(|e| format!("创建账户失败: {}", e))?;

    let creds_json = serde_json::to_string(&creds).map_err(|e| format!("序列化凭证失败: {}", e))?;

    if let Err(e) =
        mellona_db::dao::acme_accounts_dao::save_credentials(pool, email, ca_url, &creds_json).await
    {
        tracing::warn!(email = email, "ACME 账户凭证持久化失败: {}", e);
    }

    tracing::debug!(email = email, ca_url = ca_url, "ACME 账户创建并持久化");
    Ok(account)
}

/// 尝试吊销证书。遍历所有 ACME 账户尝试吊销，返回成功或最后一个错误。
pub async fn revoke_cert(cert_path: &str, pool: &SqlitePool) -> Result<(), String> {
    // 读取证书 PEM 文件，提取第一个证书的 DER 编码
    let cert_pem = std::fs::read(cert_path).map_err(|e| format!("读取证书文件失败: {}", e))?;

    let cert_der = extract_first_cert_der(&cert_pem)?;

    // 获取所有 ACME 账户
    let accounts = mellona_db::dao::acme_accounts_dao::list_all_credentials(pool)
        .await
        .map_err(|e| format!("获取 ACME 账户列表失败: {}", e))?;

    if accounts.is_empty() {
        return Err(
            "没有可用的 ACME 账户，无法吊销证书。请先配置 ACME 邮箱或手动到 CA 控制台吊销。"
                .to_string(),
        );
    }

    let cert_der_ref = CertificateDer::from(cert_der.clone());
    let rev_req = RevocationRequest {
        certificate: &cert_der_ref,
        reason: Some(RevocationReason::Unspecified),
    };

    let mut last_err = String::new();
    for (_, email, encrypted_creds) in &accounts {
        // 解密凭证
        let creds_json = match mellona_core::EncryptedCredential::from_stored(encrypted_creds)
            .and_then(|c| c.decrypt())
        {
            Ok(json) => json,
            Err(e) => {
                tracing::warn!(email = email, "ACME 账户凭证解密失败: {}", e);
                last_err = format!("账户 {} 凭证解密失败", email);
                continue;
            }
        };

        let creds: instant_acme::AccountCredentials = match serde_json::from_str(&creds_json) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(email = email, "ACME 账户凭证解析失败: {}", e);
                last_err = format!("账户 {} 凭证解析失败", email);
                continue;
            }
        };

        let account = match Account::builder()
            .map_err(|e| format!("创建builder失败: {}", e))?
            .from_credentials(creds)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(email = email, "ACME 账户恢复失败: {}", e);
                last_err = format!("账户 {} 恢复失败: {}", email, e);
                continue;
            }
        };

        match account.revoke(&rev_req).await {
            Ok(()) => {
                tracing::info!("证书吊销成功（通过账户 {}）", email);
                return Ok(());
            }
            Err(e) => {
                tracing::warn!(email = email, "账户吊销失败: {}", e);
                last_err = format!("{}", e);
                continue;
            }
        }
    }

    Err(format!(
        "所有 ACME 账户均吊销失败: {}。如需吊销，请到 CA 控制台手动操作。",
        last_err
    ))
}

/// 从 PEM 编码的证书数据中提取第一个证书的 DER 编码
fn extract_first_cert_der(pem_data: &[u8]) -> Result<Vec<u8>, String> {
    use rustls_pemfile::Item;
    let mut cursor = std::io::Cursor::new(pem_data);
    let items: Vec<Result<Item, _>> = rustls_pemfile::read_all(&mut cursor).collect();

    for item in items {
        match item {
            Ok(Item::X509Certificate(der)) => return Ok(der.as_ref().to_vec()),
            Ok(_) => continue,
            Err(e) => return Err(format!("解析 PEM 条目失败: {}", e)),
        }
    }

    Err("PEM 文件中未找到证书".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_ca_url_letsencrypt() {
        let url = resolve_ca_url("letsencrypt");
        assert_eq!(url, "https://acme-v02.api.letsencrypt.org/directory");
    }

    #[test]
    fn test_resolve_ca_url_zerossl() {
        let url = resolve_ca_url("zerossl");
        assert_eq!(url, "https://acme.zerossl.com/v2/DV90");
    }

    #[test]
    fn test_resolve_ca_url_default() {
        // 未知 CA 回退到 Let's Encrypt
        let url = resolve_ca_url("unknown_ca");
        assert_eq!(url, "https://acme-v02.api.letsencrypt.org/directory");
    }

    #[test]
    fn test_resolve_ca_url_empty() {
        let url = resolve_ca_url("");
        assert_eq!(url, "https://acme-v02.api.letsencrypt.org/directory");
    }
}
