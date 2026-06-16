use crate::traits::DnsProvider;
use async_trait::async_trait;
use base64::Engine;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliyunCredentials {
    pub access_key_id: String,
    pub access_key_secret: String,
}

pub struct AliyunProvider {
    credentials: AliyunCredentials,
    client: Client,
    endpoint: String,
    display: &'static str,
}

pub struct AliyunIntlProvider {
    inner: AliyunProvider,
}

impl AliyunProvider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: AliyunCredentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析阿里云凭证失败: {}", e))?;
        if credentials.access_key_id.is_empty() || credentials.access_key_secret.is_empty() {
            return Err("阿里云 AccessKeyId/AccessKeySecret 不能为空".to_string());
        }
        Ok(Self {
            credentials,
            client: Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| format!("创建 HTTP 客户端失败: {}", e))?,
            endpoint: "alidns.aliyuncs.com".to_string(),
            display: "阿里云 Alidns",
        })
    }

    fn percent_encode(s: &str) -> String {
        urlencoding::encode(s)
            .replace('+', "%20")
            .replace('*', "%2A")
            .replace("%7E", "~")
    }

    fn sign(&self, query_string: &str) -> String {
        let string_to_sign = format!(
            "GET&{}&{}",
            Self::percent_encode("/"),
            Self::percent_encode(query_string)
        );
        let key = format!("{}&", self.credentials.access_key_secret);
        let mut mac = HmacSha1::new_from_slice(key.as_bytes()).expect("HMAC 初始化失败");
        mac.update(string_to_sign.as_bytes());
        let result = mac.finalize();

        base64::engine::general_purpose::STANDARD.encode(result.into_bytes())
    }

    fn build_common_params(&self, action: &str) -> Vec<(String, String)> {
        let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let nonce = format!(
            "{:016x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );

        vec![
            ("Format".to_string(), "JSON".to_string()),
            ("Version".to_string(), "2015-01-09".to_string()),
            (
                "AccessKeyId".to_string(),
                self.credentials.access_key_id.clone(),
            ),
            ("SignatureMethod".to_string(), "HMAC-SHA1".to_string()),
            ("Timestamp".to_string(), timestamp),
            ("SignatureVersion".to_string(), "1.0".to_string()),
            ("SignatureNonce".to_string(), nonce),
            ("Action".to_string(), action.to_string()),
        ]
    }

    async fn call_api(
        &self,
        action: &str,
        extra_params: Vec<(String, String)>,
    ) -> Result<serde_json::Value, String> {
        let mut params = self.build_common_params(action);
        params.extend(extra_params);
        params.sort_by(|a, b| a.0.cmp(&b.0));

        let query_string: String = params
            .iter()
            .map(|(k, v)| format!("{}={}", Self::percent_encode(k), Self::percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let signature = self.sign(&query_string);
        let signed_query = format!(
            "{}&Signature={}",
            query_string,
            Self::percent_encode(&signature)
        );

        let url = format!("https://{}/?{}", self.endpoint, signed_query);

        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("阿里云 API 请求失败: {}", e))?;

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("阿里云 API 响应解析失败: {}", e))?;

        if let Some(code) = body["Code"].as_str() {
            let message = body["Message"].as_str().unwrap_or("Unknown");
            return Err(format!("阿里云 API 错误: {} - {}", code, message));
        }

        Ok(body)
    }

    async fn find_record_id(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let resp = self
            .call_api(
                "DescribeDomainRecords",
                vec![
                    ("DomainName".to_string(), domain_name.to_string()),
                    ("TypeKeyWord".to_string(), record_type.to_string()),
                    ("RRKeyWord".to_string(), rr.to_string()),
                    ("PageSize".to_string(), "100".to_string()),
                ],
            )
            .await?;

        let records = resp["DomainRecords"]["Record"]
            .as_array()
            .ok_or("阿里云记录列表解析失败")?;

        for r in records {
            if r["RR"].as_str() == Some(rr) {
                return Ok(r["RecordId"].as_str().map(|s| s.to_string()));
            }
        }

        Ok(None)
    }
}

impl AliyunIntlProvider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: AliyunCredentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析阿里云国际凭证失败: {}", e))?;
        if credentials.access_key_id.is_empty() || credentials.access_key_secret.is_empty() {
            return Err("阿里云国际 AccessKeyId/AccessKeySecret 不能为空".to_string());
        }
        Ok(Self {
            inner: AliyunProvider {
                credentials,
                client: Client::builder()
                    .no_proxy()
                    .build()
                    .map_err(|e| format!("创建 HTTP 客户端失败: {}", e))?,
                endpoint: "alidns.aliyuncs.com".to_string(),
                display: "阿里云 Alidns (国际)",
            },
        })
    }
}

#[async_trait]
impl DnsProvider for AliyunProvider {
    fn provider_id(&self) -> &str {
        "aliyun"
    }

    fn display_name(&self) -> &str {
        self.display
    }

    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String> {
        let resp = self
            .call_api(
                "DescribeDomains",
                vec![("PageSize".to_string(), "100".to_string())],
            )
            .await?;

        let domains = resp["Domains"]["Domain"]
            .as_array()
            .ok_or("阿里云域名列表解析失败")?;

        let mut best_match: Option<String> = None;
        for d in domains {
            if let Some(name) = d["DomainName"].as_str()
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

        best_match.ok_or_else(|| format!("阿里云未找到域名: {}", full_domain))
    }

    async fn set_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<(), String> {
        let rr = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        let existing = self.find_record_id(domain, rr, record_type).await?;
        if let Some(record_id) = existing {
            self.call_api(
                "UpdateDomainRecord",
                vec![
                    ("RecordId".to_string(), record_id),
                    ("RR".to_string(), rr.to_string()),
                    ("Type".to_string(), record_type.to_string()),
                    ("Value".to_string(), value.to_string()),
                    ("TTL".to_string(), ttl.to_string()),
                ],
            )
            .await?;
        } else {
            self.call_api(
                "AddDomainRecord",
                vec![
                    ("DomainName".to_string(), domain.to_string()),
                    ("RR".to_string(), rr.to_string()),
                    ("Type".to_string(), record_type.to_string()),
                    ("Value".to_string(), value.to_string()),
                    ("TTL".to_string(), ttl.to_string()),
                ],
            )
            .await?;
        }

        tracing::debug!(
            domain = domain,
            rr = rr,
            record_type = record_type,
            value = value,
            "阿里云 DNS 记录已设置"
        );
        Ok(())
    }

    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let rr = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        let resp = self
            .call_api(
                "DescribeDomainRecords",
                vec![
                    ("DomainName".to_string(), domain.to_string()),
                    ("TypeKeyWord".to_string(), record_type.to_string()),
                    ("RRKeyWord".to_string(), rr.to_string()),
                    ("PageSize".to_string(), "100".to_string()),
                ],
            )
            .await?;

        let records = resp["DomainRecords"]["Record"]
            .as_array()
            .ok_or("阿里云记录列表解析失败")?;

        for r in records {
            if r["RR"].as_str() == Some(rr) {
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
        let rr = if host.is_empty() || host == "@" {
            "@"
        } else {
            host
        };

        if let Some(record_id) = self.find_record_id(domain, rr, record_type).await? {
            self.call_api(
                "DeleteDomainRecord",
                vec![("RecordId".to_string(), record_id)],
            )
            .await?;
        }

        tracing::debug!(
            domain = domain,
            rr = rr,
            record_type = record_type,
            "阿里云 DNS 记录已删除"
        );
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for AliyunIntlProvider {
    fn provider_id(&self) -> &str {
        "aliyun_intl"
    }

    fn display_name(&self) -> &str {
        "阿里云 Alidns (国际)"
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
