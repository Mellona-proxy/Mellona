use async_trait::async_trait;

pub fn join_fqdn(host: &str, domain: &str) -> String {
    if host.is_empty() || host == "@" {
        domain.to_string()
    } else {
        format!("{}.{}", host, domain)
    }
}

fn compute_acme_host(full_domain: &str, zone: &str) -> Result<String, String> {
    // 泛域名 *.example.com 的 ACME challenge 记录在 _acme-challenge.example.com
    let effective_domain = full_domain.strip_prefix("*.").unwrap_or(full_domain);

    if effective_domain == zone {
        Ok("_acme-challenge".to_string())
    } else {
        let suffix = format!(".{}", zone);
        if effective_domain.ends_with(&suffix) {
            Ok(format!(
                "_acme-challenge.{}",
                &effective_domain[..effective_domain.len() - suffix.len()]
            ))
        } else {
            Err(format!("域名 {} 不属于 Zone {}", full_domain, zone))
        }
    }
}

#[async_trait]
pub trait DnsProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn display_name(&self) -> &str;

    async fn set_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<(), String>;
    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String>;
    async fn remove_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        value: &str,
    ) -> Result<(), String>;
    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String>;

    async fn set_txt_record(&self, domain: &str, value: &str) -> Result<(), String> {
        let zone = self.find_zone_domain(domain).await?;
        let host = compute_acme_host(domain, &zone)?;
        self.set_record(&host, &zone, "TXT", value, 120).await
    }

    async fn remove_txt_record(&self, domain: &str, value: &str) -> Result<(), String> {
        let zone = self.find_zone_domain(domain).await?;
        let host = compute_acme_host(domain, &zone)?;
        self.remove_record(&host, &zone, "TXT", value).await
    }
}

pub mod aliyun;
pub mod cloudflare;
pub mod rfc2136;
pub mod tencent_cloud;

pub fn create_provider(
    provider_id: &str,
    credentials: &str,
) -> Result<Box<dyn DnsProvider>, String> {
    match provider_id {
        "cloudflare" => Ok(Box::new(cloudflare::CloudflareProvider::new(credentials)?)),
        "tencent_cloud" => Ok(Box::new(tencent_cloud::TencentCloudProvider::new(
            credentials,
        )?)),
        "tencent_cloud_intl" => Ok(Box::new(tencent_cloud::TencentCloudIntlProvider::new(
            credentials,
        )?)),
        "aliyun" => Ok(Box::new(aliyun::AliyunProvider::new(credentials)?)),
        "aliyun_intl" => Ok(Box::new(aliyun::AliyunIntlProvider::new(credentials)?)),
        "rfc2136" => Ok(Box::new(rfc2136::Rfc2136Provider::new(credentials)?)),
        _ => Err(format!("不支持的 DNS Provider: {}", provider_id)),
    }
}
