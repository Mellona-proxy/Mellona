use crate::traits::DnsProvider;
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TencentCloudCredentials {
    pub secret_id: String,
    pub secret_key: String,
}

pub struct TencentCloudProvider {
    credentials: TencentCloudCredentials,
    client: Client,
    endpoint: String,
    display: &'static str,
}

pub struct TencentCloudIntlProvider {
    inner: TencentCloudProvider,
}

impl TencentCloudProvider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: TencentCloudCredentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析腾讯云凭证失败: {}", e))?;
        if credentials.secret_id.is_empty() || credentials.secret_key.is_empty() {
            return Err("腾讯云 SecretId/SecretKey 不能为空".to_string());
        }
        Ok(Self {
            credentials,
            client: Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| format!("创建 HTTP 客户端失败: {}", e))?,
            endpoint: "dnspod.tencentcloudapi.com".to_string(),
            display: "腾讯云 DNSPod",
        })
    }

    fn sign(
        &self,
        payload: &str,
        timestamp: i64,
        date: &str,
        action: &str,
    ) -> Result<(String, String), String> {
        let service = "dnspod";
        let host = &self.endpoint;
        let algorithm = "TC3-HMAC-SHA256";
        let ct = "application/json; charset=utf-8";

        let action_lower = action.to_lowercase();

        let canonical_request = format!(
            "POST\n/\n\ncontent-type:{}\nhost:{}\nx-tc-action:{}\n\ncontent-type;host;x-tc-action\n{}",
            ct,
            host,
            action_lower,
            hex::encode(sha2_digest(payload.as_bytes()))
        );

        let string_to_sign = format!(
            "{}\n{}\n{}/{}/{}\n{}",
            algorithm,
            timestamp,
            date,
            service,
            "tc3_request",
            hex::encode(sha2_digest(canonical_request.as_bytes()))
        );

        let secret_date = hmac_sha256(
            format!("TC3{}", self.credentials.secret_key).as_bytes(),
            date.as_bytes(),
        )?;
        let secret_service = hmac_sha256(&secret_date, service.as_bytes())?;
        let secret_signing = hmac_sha256(&secret_service, "tc3_request".as_bytes())?;
        let signature = hmac_sha256_hex(&secret_signing, string_to_sign.as_bytes())?;

        let authorization = format!(
            "{} Credential={}/{}/{}/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature={}",
            algorithm, self.credentials.secret_id, date, service, signature
        );

        Ok((authorization, signature))
    }

    async fn call_api(
        &self,
        action: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let payload = params.to_string();
        let now = chrono::Utc::now();
        let timestamp = now.timestamp();
        let date = now.format("%Y-%m-%d").to_string();

        let (authorization, _) = self.sign(&payload, timestamp, &date, action)?;

        let resp = self
            .client
            .post(format!("https://{}", self.endpoint))
            .header("Authorization", authorization)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Host", &self.endpoint)
            .header("X-TC-Action", action)
            .header("X-TC-Timestamp", timestamp.to_string())
            .header("X-TC-Version", "2021-03-23")
            .body(payload)
            .send()
            .await
            .map_err(|e| format!("腾讯云 API 请求失败: {}", e))?;

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("腾讯云 API 响应解析失败: {}", e))?;

        if let Some(error) = body["Response"]["Error"].as_object() {
            let code = error
                .get("Code")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown");
            let message = error
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown");
            return Err(format!("腾讯云 API 错误: {} - {}", code, message));
        }

        Ok(body)
    }

    async fn find_record_id(
        &self,
        domain: &str,
        sub_domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let resp = self
            .call_api(
                "DescribeRecordList",
                &serde_json::json!({
                    "Domain": domain,
                    "RecordType": record_type,
                    "SubDomain": sub_domain,
                    "Offset": 0,
                    "Limit": 100
                }),
            )
            .await?;

        let records = resp["Response"]["RecordList"]
            .as_array()
            .ok_or("腾讯云记录列表解析失败")?;

        for r in records {
            if r["Name"].as_str() == Some(sub_domain) {
                return Ok(r["RecordId"].as_str().map(|s| s.to_string()));
            }
        }

        Ok(None)
    }
}

impl TencentCloudIntlProvider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: TencentCloudCredentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析腾讯云国际凭证失败: {}", e))?;
        if credentials.secret_id.is_empty() || credentials.secret_key.is_empty() {
            return Err("腾讯云国际 SecretId/SecretKey 不能为空".to_string());
        }
        Ok(Self {
            inner: TencentCloudProvider {
                credentials,
                client: Client::builder()
                    .no_proxy()
                    .build()
                    .map_err(|e| format!("创建 HTTP 客户端失败: {}", e))?,
                endpoint: "dnspod.intl.tencentcloudapi.com".to_string(),
                display: "腾讯云 DNSPod (国际)",
            },
        })
    }
}

fn sha2_digest(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| format!("HMAC 初始化失败: {}", e))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> Result<String, String> {
    let result = hmac_sha256(key, data)?;
    Ok(hex::encode(result))
}

#[async_trait]
impl DnsProvider for TencentCloudProvider {
    fn provider_id(&self) -> &str {
        "tencent_cloud"
    }

    fn display_name(&self) -> &str {
        self.display
    }

    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String> {
        let resp = self
            .call_api(
                "DescribeDomainList",
                &serde_json::json!({
                    "Offset": 0,
                    "Limit": 100
                }),
            )
            .await?;

        let domains = resp["Response"]["DomainList"]
            .as_array()
            .ok_or("腾讯云域名列表解析失败")?;

        let mut best_match: Option<String> = None;
        for d in domains {
            if let Some(name) = d["Name"].as_str()
                && (full_domain == name || full_domain.ends_with(&format!(".{}", name)))
            {
                match &best_match {
                    Some(best) if name.len() > best.len() => {
                        best_match = Some(name.to_string());
                    }
                    None => {
                        best_match = Some(name.to_string());
                    }
                    _ => {}
                }
            }
        }

        best_match.ok_or_else(|| format!("腾讯云未找到域名: {}", full_domain))
    }

    async fn set_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<(), String> {
        let sub_domain = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        let existing = self.find_record_id(domain, sub_domain, record_type).await?;
        if let Some(record_id) = existing {
            self.call_api(
                "ModifyRecord",
                &serde_json::json!({
                    "Domain": domain,
                    "RecordId": record_id.parse::<i64>().unwrap_or(0),
                    "SubDomain": sub_domain,
                    "RecordType": record_type,
                    "RecordLine": "默认",
                    "Value": value,
                    "TTL": ttl
                }),
            )
            .await?;
        } else {
            self.call_api(
                "CreateRecord",
                &serde_json::json!({
                    "Domain": domain,
                    "SubDomain": sub_domain,
                    "RecordType": record_type,
                    "RecordLine": "默认",
                    "Value": value,
                    "TTL": ttl
                }),
            )
            .await?;
        }

        tracing::debug!(
            domain = domain,
            sub_domain = sub_domain,
            record_type = record_type,
            value = value,
            "腾讯云 DNS 记录已设置"
        );
        Ok(())
    }

    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let sub_domain = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        let resp = self
            .call_api(
                "DescribeRecordList",
                &serde_json::json!({
                    "Domain": domain,
                    "RecordType": record_type,
                    "SubDomain": sub_domain,
                    "Offset": 0,
                    "Limit": 100
                }),
            )
            .await?;

        let records = resp["Response"]["RecordList"]
            .as_array()
            .ok_or("腾讯云记录列表解析失败")?;

        for r in records {
            if r["Name"].as_str() == Some(sub_domain) {
                return Ok(r["Value"].as_str().map(|s| s.to_string()));
            }
        }

        Ok(None)
    }

    async fn remove_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        _value: &str,
    ) -> Result<(), String> {
        let sub_domain = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        if let Some(record_id) = self.find_record_id(domain, sub_domain, record_type).await? {
            self.call_api(
                "DeleteRecord",
                &serde_json::json!({
                    "Domain": domain,
                    "RecordId": record_id.parse::<i64>().unwrap_or(0)
                }),
            )
            .await?;
        }

        tracing::debug!(
            domain = domain,
            sub_domain = sub_domain,
            record_type = record_type,
            "腾讯云 DNS 记录已删除"
        );
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for TencentCloudIntlProvider {
    fn provider_id(&self) -> &str {
        "tencent_cloud_intl"
    }

    fn display_name(&self) -> &str {
        "腾讯云 DNSPod (国际)"
    }

    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String> {
        self.inner.find_zone_domain(full_domain).await
    }

    async fn set_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<(), String> {
        self.inner
            .set_record(host, domain, record_type, value, ttl)
            .await
    }

    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        self.inner.get_record_value(host, domain, record_type).await
    }

    async fn remove_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
    ) -> Result<(), String> {
        self.inner
            .remove_record(host, domain, record_type, value)
            .await
    }
}
