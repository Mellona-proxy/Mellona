use async_trait::async_trait;
use mellona_core::SharedState;
use pingora::listeners::TlsAccept;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use pingora::protocols::tls::TlsRef;
use pingora::proxy::http_proxy_service;
use pingora::server::{RunArgs, ShutdownSignal, ShutdownSignalWatch};
use pingora::tls::ext;
use pingora::tls::ssl::SslVersion;
use pingora_core::server::configuration::ServerConf;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::logic::MellonaProxyLogic;

pub struct DynamicCert {
    shared: Arc<SharedState>,
}

#[async_trait]
impl TlsAccept for DynamicCert {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let domain = ssl
            .servername(pingora::tls::ssl::NameType::HOST_NAME)
            .map(|s| s.to_string());

        if let Some(domain) = domain {
            if let Some(guard) = self.shared.certs.get(&domain) {
                let (leaf, chain, key) = guard.value();
                if ext::ssl_use_certificate(ssl, leaf).is_err() {
                    tracing::debug!("TLS: {} 设置证书失败", domain);
                } else if ext::ssl_use_private_key(ssl, key).is_err() {
                    tracing::debug!("TLS: {} 设置私钥失败", domain);
                } else {
                    for intermediate in chain {
                        if ext::ssl_add_chain_cert(ssl, intermediate).is_err() {
                            tracing::debug!("TLS: {} 添加中间证书失败", domain);
                        }
                    }
                    tracing::debug!("TLS: {} 握手成功", domain);
                }
            } else if let Some(wildcard) = wildcard_match(&self.shared, &domain) {
                if let Some(guard) = self.shared.certs.get(&wildcard) {
                    let (leaf, chain, key) = guard.value();
                    if ext::ssl_use_certificate(ssl, leaf).is_err() {
                        tracing::debug!("TLS: {} 设置通配符证书失败", domain);
                    } else if ext::ssl_use_private_key(ssl, key).is_err() {
                        tracing::debug!("TLS: {} 设置通配符私钥失败", domain);
                    } else {
                        for intermediate in chain {
                            if ext::ssl_add_chain_cert(ssl, intermediate).is_err() {
                                tracing::debug!("TLS: {} 添加通配符中间证书失败", domain);
                            }
                        }
                        tracing::debug!("TLS: {} 使用通配符证书 {} 握手成功", domain, wildcard);
                    }
                }
            } else {
                tracing::debug!("TLS: {} 无匹配证书，握手将被拒绝", domain);
            }
        } else {
            tracing::debug!("TLS: 无 SNI，握手将被拒绝");
        }
    }
}

/// 通配符证书匹配：对于 `test.lab.example.com`，尝试查找 `*.lab.example.com`
fn wildcard_match(certs: &mellona_core::SharedState, domain: &str) -> Option<String> {
    // 逐级向上尝试通配符匹配
    // test.lab.example.com → *.lab.example.com → *.example.com → *.com
    let mut rest = domain;
    while let Some(dot_pos) = rest.find('.') {
        let wildcard = format!("*{}", &rest[dot_pos..]);
        if certs.certs.contains_key(&wildcard) {
            return Some(wildcard);
        }
        rest = &rest[dot_pos + 1..];
    }
    None
}

struct CancellationTokenShutdown {
    token: CancellationToken,
}

#[async_trait]
impl ShutdownSignalWatch for CancellationTokenShutdown {
    async fn recv(&self) -> ShutdownSignal {
        self.token.cancelled().await;
        tracing::debug!("CancellationToken 触发，Pingora 开始优雅停机");
        ShutdownSignal::GracefulTerminate
    }
}

pub fn start_proxy(shared: Arc<SharedState>, db_pool: Arc<sqlx::SqlitePool>) -> Result<()> {
    let mut conf = ServerConf::new().unwrap_or_default();
    conf.grace_period_seconds = Some(0);
    conf.graceful_shutdown_timeout_seconds = Some(5);

    let mut server = Server::new_with_opt_and_conf(None::<Opt>, conf);
    server.bootstrap();

    let http_logic = MellonaProxyLogic {
        shared: Arc::clone(&shared),
        is_https: false,
        db_pool: Some(Arc::clone(&db_pool)),
        regex_cache: std::sync::RwLock::new(HashMap::new()),
    };
    let mut http_service = http_proxy_service(&server.configuration, http_logic);
    let http_addr = &shared.config.http_listen_addr;
    http_service.add_tcp(http_addr);
    server.add_service(http_service);

    let https_logic = MellonaProxyLogic {
        shared: Arc::clone(&shared),
        is_https: true,
        db_pool: Some(Arc::clone(&db_pool)),
        regex_cache: std::sync::RwLock::new(HashMap::new()),
    };
    let mut https_service = http_proxy_service(&server.configuration, https_logic);
    let https_addr = &shared.config.https_listen_addr;

    let cert_handler = Box::new(DynamicCert {
        shared: Arc::clone(&shared),
    });
    let mut tls_settings = TlsSettings::with_callbacks(cert_handler)?;
    tls_settings.enable_h2();

    // 仅允许 TLS 1.2+，禁用 TLS 1.0/1.1（存在 POODLE/BEAST 等不可修复漏洞）
    tls_settings
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| {
            pingora::Error::because(
                pingora::ErrorType::InternalError,
                "设置 TLS 最低协议版本失败",
                e,
            )
        })?;
    tls_settings
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| {
            pingora::Error::because(
                pingora::ErrorType::InternalError,
                "设置 TLS 最高协议版本失败",
                e,
            )
        })?;

    // TLS 1.3 密码套件：仅 AEAD + 前向保密
    tls_settings
        .set_ciphersuites(
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
        )
        .map_err(|e| {
            pingora::Error::because(
                pingora::ErrorType::InternalError,
                "设置 TLS 1.3 密码套件失败",
                e,
            )
        })?;

    // TLS 1.2 密码套件：仅 ECDHE + AESGCM/CHACHA20，移除所有 RSA 密钥交换和 CBC 模式
    tls_settings
        .set_cipher_list(
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
         ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
         ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        )
        .map_err(|e| {
            pingora::Error::because(
                pingora::ErrorType::InternalError,
                "设置 TLS 1.2 密码套件失败",
                e,
            )
        })?;

    https_service.add_tls_with_settings(https_addr, None, tls_settings);
    server.add_service(https_service);

    tracing::debug!(
        "Pingora HTTP 代理启动: http={}, https={}",
        http_addr,
        https_addr
    );

    let shutdown_watcher = Box::new(CancellationTokenShutdown {
        token: shared.shutdown.clone(),
    });

    server.run(RunArgs {
        shutdown_signal: shutdown_watcher,
    });

    Ok(())
}
