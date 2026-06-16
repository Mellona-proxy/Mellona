use crate::traits::DnsProvider;
use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareCredentials {
    pub api_token: String,
}

pub struct CloudflareProvider {
    credentials: CloudflareCredentials,
    client: Client,
}

impl CloudflareProvider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: CloudflareCredentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析 Cloudflare 凭证失败: {}", e))?;
        if credentials.api_token.is_empty() {
            return Err("Cloudflare API Token 不能为空".to_string());
        }
        Ok(Self {
            credentials,
            client: Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| format!("创建 HTTP 客户端失败: {}", e))?,
        })
    }

    async fn find_zone_id(&self, domain: &str) -> Result<String, String> {
        let parts: Vec<&str> = domain.split('.').collect();
        for i in 0..parts.len().saturating_sub(1) {
            let zone_name = parts[i..].join(".");
            match self.query_zone_by_name(&zone_name).await {
                Ok(Some(zone_id)) => return Ok(zone_id),
                Ok(None) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(format!("Cloudflare 未找到 Zone: {}", domain))
    }

    async fn query_zone_by_name(&self, zone_name: &str) -> Result<Option<String>, String> {
        let resp = self
            .client
            .get("https://api.cloudflare.com/client/v4/zones")
            .header(
                "Authorization",
                format!("Bearer {}", self.credentials.api_token),
            )
            .query(&[("name", zone_name)])
            .send()
            .await
            .map_err(|e| format!("Cloudflare API 请求失败: {}", e))?;

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Cloudflare API 响应解析失败: {}", e))?;

        if !body["success"].as_bool().unwrap_or(false) {
            let errors = body["errors"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e["message"].as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            return Err(format!("Cloudflare 查询 Zone 失败: {}", errors));
        }

        Ok(body["result"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|z| z["id"].as_str())
            .map(|s| s.to_string()))
    }

    async fn find_record(
        &self,
        zone_id: &str,
        record_name: &str,
        record_type: &str,
    ) -> Result<Option<serde_json::Value>, String> {
        let resp = self
            .client
            .get(format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                zone_id
            ))
            .header(
                "Authorization",
                format!("Bearer {}", self.credentials.api_token),
            )
            .query(&[("type", record_type), ("name", record_name)])
            .send()
            .await
            .map_err(|e| format!("Cloudflare API 请求失败: {}", e))?;

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Cloudflare API 响应解析失败: {}", e))?;

        Ok(body["result"]
            .as_array()
            .and_then(|arr| arr.first())
            .cloned())
    }

    fn check_success(&self, body: &serde_json::Value, action: &str) -> Result<(), String> {
        if !body["success"].as_bool().unwrap_or(false) {
            let errors = body["errors"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e["message"].as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            return Err(format!("Cloudflare {} 失败: {}", action, errors));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for CloudflareProvider {
    fn provider_id(&self) -> &str {
        "cloudflare"
    }

    fn display_name(&self) -> &str {
        "Cloudflare"
    }

    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String> {
        let parts: Vec<&str> = full_domain.split('.').collect();
        for i in 0..parts.len().saturating_sub(1) {
            let zone_name = parts[i..].join(".");
            match self.query_zone_by_name(&zone_name).await {
                Ok(Some(_)) => return Ok(zone_name),
                Ok(None) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(format!("Cloudflare 未找到 Zone: {}", full_domain))
    }

    async fn set_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<(), String> {
        let fqdn = crate::traits::join_fqdn(host, domain);
        let zone_id = self.find_zone_id(domain).await?;
        let existing = self.find_record(&zone_id, &fqdn, record_type).await?;

        if let Some(record) = existing {
            let record_id = record["id"].as_str().ok_or("Cloudflare 记录 ID 解析失败")?;
            let resp = self
                .client
                .put(format!(
                    "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                    zone_id, record_id
                ))
                .header(
                    "Authorization",
                    format!("Bearer {}", self.credentials.api_token),
                )
                .json(&serde_json::json!({
                    "type": record_type,
                    "name": fqdn,
                    "content": value,
                    "ttl": ttl,
                    "proxied": false
                }))
                .send()
                .await
                .map_err(|e| format!("Cloudflare API 请求失败: {}", e))?;

            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Cloudflare API 响应解析失败: {}", e))?;
            self.check_success(&body, "更新记录")?;
        } else {
            let resp = self
                .client
                .post(format!(
                    "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                    zone_id
                ))
                .header(
                    "Authorization",
                    format!("Bearer {}", self.credentials.api_token),
                )
                .json(&serde_json::json!({
                    "type": record_type,
                    "name": fqdn,
                    "content": value,
                    "ttl": ttl,
                    "proxied": false
                }))
                .send()
                .await
                .map_err(|e| format!("Cloudflare API 请求失败: {}", e))?;

            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Cloudflare API 响应解析失败: {}", e))?;
            self.check_success(&body, "创建记录")?;
        }

        tracing::debug!(fqdn = %fqdn, record_type = record_type, value = value, "Cloudflare DNS 记录已设置");
        Ok(())
    }

    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let fqdn = crate::traits::join_fqdn(host, domain);
        let zone_id = self.find_zone_id(domain).await?;
        let record = self.find_record(&zone_id, &fqdn, record_type).await?;
        Ok(record.and_then(|r| r["content"].as_str().map(|s| s.to_string())))
    }

    async fn remove_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        _value: &str,
    ) -> Result<(), String> {
        let fqdn = crate::traits::join_fqdn(host, domain);
        let zone_id = self.find_zone_id(domain).await?;
        let existing = self.find_record(&zone_id, &fqdn, record_type).await?;

        if let Some(record) = existing {
            let record_id = record["id"].as_str().ok_or("Cloudflare 记录 ID 解析失败")?;
            let resp = self
                .client
                .delete(format!(
                    "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                    zone_id, record_id
                ))
                .header(
                    "Authorization",
                    format!("Bearer {}", self.credentials.api_token),
                )
                .send()
                .await
                .map_err(|e| format!("Cloudflare API 请求失败: {}", e))?;

            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Cloudflare API 响应解析失败: {}", e))?;
            self.check_success(&body, "删除记录")?;
        }

        tracing::debug!(fqdn = %fqdn, record_type = record_type, "Cloudflare DNS 记录已删除");
        Ok(())
    }
}
