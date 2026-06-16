use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use hickory_client::client::{AsyncClient, ClientHandle, Signer};
use hickory_client::proto::iocompat::AsyncIoTokioAsStd;
use hickory_client::proto::op::ResponseCode;
use hickory_client::proto::rr::dnssec::rdata::tsig::TsigAlgorithm;
use hickory_client::proto::rr::dnssec::tsig::TSigner;
use hickory_client::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use hickory_client::proto::tcp::TcpClientStream;
use hickory_client::proto::udp::UdpClientStream;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, UdpSocket};

use crate::traits::DnsProvider;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc2136Credentials {
    pub server: String,
    pub key_name: String,
    pub key: String,
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub zone: Option<String>,
}

fn default_algorithm() -> String {
    "hmac-sha256".to_string()
}

fn default_protocol() -> String {
    "tcp".to_string()
}

pub struct Rfc2136Provider {
    credentials: Rfc2136Credentials,
}

impl Rfc2136Provider {
    pub fn new(credentials_json: &str) -> Result<Self, String> {
        let credentials: Rfc2136Credentials = serde_json::from_str(credentials_json)
            .map_err(|e| format!("解析 RFC 2136 凭证失败: {}", e))?;

        if credentials.server.is_empty() {
            return Err("RFC 2136 服务器地址不能为空".to_string());
        }
        if credentials.key_name.is_empty() {
            return Err("RFC 2136 TSIG 密钥名称不能为空".to_string());
        }
        if credentials.key.is_empty() {
            return Err("RFC 2136 TSIG 密钥不能为空".to_string());
        }

        Ok(Self { credentials })
    }

    fn parse_server_addr(&self) -> Result<SocketAddr, String> {
        self.credentials.server.parse::<SocketAddr>().map_err(|e| {
            format!(
                "RFC 2136 服务器地址格式错误 '{}': {}",
                self.credentials.server, e
            )
        })
    }

    fn parse_algorithm(&self) -> Result<TsigAlgorithm, String> {
        match self.credentials.algorithm.to_lowercase().as_str() {
            "hmac-md5" => Ok(TsigAlgorithm::HmacMd5),
            "hmac-sha1" => Ok(TsigAlgorithm::HmacSha1),
            "hmac-sha256" => Ok(TsigAlgorithm::HmacSha256),
            "hmac-sha384" => Ok(TsigAlgorithm::HmacSha384),
            "hmac-sha512" => Ok(TsigAlgorithm::HmacSha512),
            other => Err(format!("不支持的 TSIG 算法: {}", other)),
        }
    }

    fn create_signer(&self) -> Result<Arc<Signer>, String> {
        let algorithm = self.parse_algorithm()?;
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.credentials.key)
            .map_err(|e| format!("RFC 2136 TSIG 密钥 Base64 解码失败: {}", e))?;
        let key_name = Name::from_str(&self.credentials.key_name)
            .map_err(|e| format!("RFC 2136 TSIG 密钥名称解析失败: {}", e))?;

        let tsigner = TSigner::new(key_bytes, algorithm, key_name, 300)
            .map_err(|e| format!("RFC 2136 TSigner 创建失败: {}", e))?;
        Ok(Arc::new(Signer::from(tsigner)))
    }

    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        signer: Arc<Signer>,
    ) -> Result<AsyncClient, String> {
        let (stream, sender) =
            TcpClientStream::<AsyncIoTokioAsStd<TcpStream>>::with_bind_addr_and_timeout(
                addr,
                None,
                std::time::Duration::from_secs(10),
            );

        let (client, bg) = AsyncClient::new(stream, sender, Some(signer))
            .await
            .map_err(|e| format!("RFC 2136 TCP 连接失败: {}", e))?;

        tokio::spawn(bg);
        Ok(client)
    }

    async fn connect_udp(
        &self,
        addr: SocketAddr,
        signer: Arc<Signer>,
    ) -> Result<AsyncClient, String> {
        let stream = UdpClientStream::<UdpSocket, Signer>::with_timeout_and_signer_and_bind_addr(
            addr,
            std::time::Duration::from_secs(10),
            Some(signer),
            None,
        );

        let (client, bg) = AsyncClient::connect(stream)
            .await
            .map_err(|e| format!("RFC 2136 UDP 连接失败: {}", e))?;

        tokio::spawn(bg);
        Ok(client)
    }

    async fn connect(&self) -> Result<AsyncClient, String> {
        let addr = self.parse_server_addr()?;
        let signer = self.create_signer()?;

        match self.credentials.protocol.to_lowercase().as_str() {
            "tcp" => self.connect_tcp(addr, signer).await,
            "udp" => self.connect_udp(addr, signer).await,
            other => Err(format!("不支持的协议: {}，仅支持 tcp/udp", other)),
        }
    }

    fn parse_record_type(record_type: &str) -> Result<RecordType, String> {
        match record_type.to_uppercase().as_str() {
            "A" => Ok(RecordType::A),
            "AAAA" => Ok(RecordType::AAAA),
            "TXT" => Ok(RecordType::TXT),
            "CNAME" => Ok(RecordType::CNAME),
            "MX" => Ok(RecordType::MX),
            "NS" => Ok(RecordType::NS),
            "SRV" => Ok(RecordType::SRV),
            other => Err(format!("RFC 2136 不支持的记录类型: {}", other)),
        }
    }

    fn build_rdata(record_type: &str, value: &str) -> Result<RData, String> {
        match record_type.to_uppercase().as_str() {
            "A" => {
                let ip: Ipv4Addr = value
                    .parse()
                    .map_err(|e| format!("无效 IPv4 地址 '{}': {}", value, e))?;
                Ok(RData::A(hickory_client::proto::rr::rdata::A(ip)))
            }
            "AAAA" => {
                let ip: Ipv6Addr = value
                    .parse()
                    .map_err(|e| format!("无效 IPv6 地址 '{}': {}", value, e))?;
                Ok(RData::AAAA(hickory_client::proto::rr::rdata::AAAA(ip)))
            }
            "TXT" => Ok(RData::TXT(hickory_client::proto::rr::rdata::TXT::new(
                vec![value.to_string()],
            ))),
            "CNAME" => {
                let name = Name::from_str(value)
                    .map_err(|e| format!("CNAME 目标域名解析失败 '{}': {}", value, e))?;
                Ok(RData::CNAME(hickory_client::proto::rr::rdata::CNAME(name)))
            }
            _ => Err(format!("RFC 2136 不支持构建记录类型: {}", record_type)),
        }
    }

    fn ensure_fqdn(name: &str) -> String {
        if name.ends_with('.') {
            name.to_string()
        } else {
            format!("{}.", name)
        }
    }

    fn check_response(response_code: ResponseCode, action: &str) -> Result<(), String> {
        match response_code {
            ResponseCode::NoError => Ok(()),
            ResponseCode::Refused => Err(format!(
                "RFC 2136 {} 被拒绝 (Refused)，请检查 TSIG 密钥和权限",
                action
            )),
            ResponseCode::NotAuth => Err(format!(
                "RFC 2136 {} 认证失败 (NotAuth)，请检查 TSIG 密钥",
                action
            )),
            ResponseCode::NotZone => Err(format!("RFC 2136 {} 不在 Zone 内 (NotZone)", action)),
            ResponseCode::YXRRSet => Err(format!("RFC 2136 {} 记录集已存在 (YXRRSet)", action)),
            ResponseCode::NXRRSet => Err(format!("RFC 2136 {} 记录集不存在 (NXRRSet)", action)),
            other => Err(format!("RFC 2136 {} 失败: {}", action, other)),
        }
    }
}

#[async_trait]
impl DnsProvider for Rfc2136Provider {
    fn provider_id(&self) -> &str {
        "rfc2136"
    }

    fn display_name(&self) -> &str {
        "RFC 2136 (TSIG)"
    }

    async fn find_zone_domain(&self, full_domain: &str) -> Result<String, String> {
        if let Some(ref zone) = self.credentials.zone
            && !zone.is_empty()
        {
            return Ok(zone.clone());
        }
        let parts: Vec<&str> = full_domain.split('.').collect();
        let mut client = self.connect().await?;
        for i in 0..parts.len().saturating_sub(1) {
            let zone_name = parts[i..].join(".");
            let zone_fqdn = Self::ensure_fqdn(&zone_name);
            let name = Name::from_str(&zone_fqdn)
                .map_err(|e| format!("域名解析失败 '{}': {}", zone_fqdn, e))?;
            match client.query(name, DNSClass::IN, RecordType::SOA).await {
                Ok(response) if response.response_code() == ResponseCode::NoError => {
                    return Ok(zone_name);
                }
                _ => continue,
            }
        }
        Ok(full_domain.to_string())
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
        let rr_type = Self::parse_record_type(record_type)?;
        let rdata = Self::build_rdata(record_type, value)?;
        let fqdn_name = Name::from_str(&Self::ensure_fqdn(&fqdn))
            .map_err(|e| format!("域名解析失败 '{}': {}", fqdn, e))?;
        let zone = Name::from_str(&Self::ensure_fqdn(domain))
            .map_err(|e| format!("Zone 名称解析失败 '{}': {}", domain, e))?;

        let mut client = self.connect().await?;

        let existing = client.query(fqdn_name.clone(), DNSClass::IN, rr_type).await;

        if let Ok(response) = existing
            && response.response_code() == ResponseCode::NoError
            && !response.answers().is_empty()
        {
            let delete_record = Record::with(fqdn_name.clone(), rr_type, 0);
            let delete_result = client
                .delete_rrset(delete_record, zone.clone())
                .await
                .map_err(|e| format!("RFC 2136 删除旧记录失败: {}", e))?;
            Self::check_response(delete_result.response_code(), "删除旧记录")?;
        }

        let record = Record::from_rdata(fqdn_name, ttl, rdata);
        let mut rrset = RecordSet::new(record.name(), record.record_type(), ttl);
        rrset.insert(record, 0);
        let create_result = client
            .create(rrset, zone)
            .await
            .map_err(|e| format!("RFC 2136 创建记录失败: {}", e))?;
        Self::check_response(create_result.response_code(), "创建记录")?;

        tracing::debug!(fqdn = %fqdn, record_type = record_type, value = value, "RFC 2136 DNS 记录已设置");
        Ok(())
    }

    async fn get_record_value(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
    ) -> Result<Option<String>, String> {
        let fqdn = crate::traits::join_fqdn(host, domain);
        let rr_type = Self::parse_record_type(record_type)?;
        let fqdn_name = Name::from_str(&Self::ensure_fqdn(&fqdn))
            .map_err(|e| format!("域名解析失败 '{}': {}", fqdn, e))?;

        let mut client = self.connect().await?;

        let response = client
            .query(fqdn_name, DNSClass::IN, rr_type)
            .await
            .map_err(|e| format!("RFC 2136 查询失败: {}", e))?;

        if response.response_code() != ResponseCode::NoError {
            return Ok(None);
        }

        let answer = response.answers().first();
        match answer {
            Some(record) => match record.data() {
                Some(RData::A(addr)) => Ok(Some(addr.0.to_string())),
                Some(RData::AAAA(addr)) => Ok(Some(addr.0.to_string())),
                Some(RData::TXT(txt)) => {
                    let text = txt
                        .iter()
                        .next()
                        .map(|bytes| String::from_utf8_lossy(bytes.as_ref()).to_string())
                        .unwrap_or_default();
                    Ok(Some(text))
                }
                Some(RData::CNAME(cname)) => Ok(Some(cname.0.to_string())),
                _ => Ok(None),
            },
            None => Ok(None),
        }
    }

    async fn remove_record(
        &self,
        host: &str,
        domain: &str,
        record_type: &str,
        _value: &str,
    ) -> Result<(), String> {
        let fqdn = crate::traits::join_fqdn(host, domain);
        let rr_type = Self::parse_record_type(record_type)?;
        let fqdn_name = Name::from_str(&Self::ensure_fqdn(&fqdn))
            .map_err(|e| format!("域名解析失败 '{}': {}", fqdn, e))?;
        let zone = Name::from_str(&Self::ensure_fqdn(domain))
            .map_err(|e| format!("Zone 名称解析失败 '{}': {}", domain, e))?;

        let mut client = self.connect().await?;

        let delete_record = Record::with(fqdn_name, rr_type, 0);
        let result = client
            .delete_rrset(delete_record, zone)
            .await
            .map_err(|e| format!("RFC 2136 删除记录失败: {}", e))?;
        Self::check_response(result.response_code(), "删除记录")?;

        tracing::debug!(fqdn = %fqdn, record_type = record_type, "RFC 2136 DNS 记录已删除");
        Ok(())
    }
}
