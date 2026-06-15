use axum::Json;
use axum::extract::State;
use mellona_core::types::{RouteEntry, StreamEntry, validate_target_addr, validate_upstream};
use mellona_db::dao::{routes_dao, settings_dao, streams_dao};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::handlers::routes::validate_webhook_url;
use crate::state::AppState;

const EXPORT_VERSION: &str = "3.0";

const SENSITIVE_SETTINGS: &[&str] = &[
    "password_hash",
    "aes_key_hex",
    "maxmind_license_key",
    "maxmind_account_id",
];

const EXPORTABLE_SETTINGS: &[&str] = &[
    "acme_email",
    "acme_ca",
    "default_site_type",
    "default_site_value",
    "trusted_proxies",
];

#[derive(Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct SettingItem {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ExportData {
    #[cfg_attr(feature = "swagger", schema(example = "3.0"))]
    pub version: String,
    pub routes: Vec<RouteEntry>,
    pub streams: Vec<StreamEntry>,
    pub settings: Vec<SettingItem>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "swagger", derive(utoipa::ToSchema))]
pub struct ImportRequest {
    pub data: ExportData,
    #[cfg_attr(feature = "swagger", schema(example = "skip"))]
    pub strategy: Option<String>,
}

#[cfg_attr(feature = "swagger", utoipa::path(
    get,
    path = "/api/export",
    responses(
        (status = 200, description = "导出所有配置")
    )
))]
pub async fn export(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
) -> Result<Json<ExportData>, ApiError> {
    let routes: Vec<RouteEntry> = state
        .shared
        .routes
        .iter()
        .map(|r| r.value().clone())
        .collect();
    let streams: Vec<StreamEntry> = state
        .shared
        .streams
        .iter()
        .map(|s| s.value().clone())
        .collect();

    let all_settings = settings_dao::list_all(&state.db).await?;
    let settings: Vec<SettingItem> = all_settings
        .into_iter()
        .filter(|(k, _)| !SENSITIVE_SETTINGS.contains(&k.as_str()))
        .map(|(key, value)| SettingItem { key, value })
        .collect();

    state
        .audit(
            "config_export",
            "system",
            &format!(
                "routes:{} streams:{} settings:{}",
                routes.len(),
                streams.len(),
                settings.len()
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(ExportData {
        version: EXPORT_VERSION.to_string(),
        routes,
        streams,
        settings,
    }))
}

#[cfg_attr(feature = "swagger", utoipa::path(
    post,
    path = "/api/import",
    request_body = ImportRequest,
    responses(
        (status = 200, description = "导入配置成功")
    )
))]
pub async fn import(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(req): Json<ImportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let strategy = req.strategy.as_deref().unwrap_or("skip");
    let overwrite = strategy == "overwrite";

    let mut routes_imported = 0u64;
    let mut routes_skipped = 0u64;
    let mut streams_imported = 0u64;
    let mut streams_skipped = 0u64;
    let mut settings_imported = 0u64;
    let mut settings_skipped = 0u64;

    for entry in req.data.routes {
        if mellona_core::types::validate_domain(&entry.domain).is_err() {
            routes_skipped += 1;
            continue;
        }

        if let Some(ref url) = entry.health_webhook_url {
            if validate_webhook_url(url).is_err() {
                routes_skipped += 1;
                continue;
            }
        }

        match entry.route_type.as_str() {
            "proxy" => {
                if validate_upstream(&entry.upstream).is_err() {
                    routes_skipped += 1;
                    continue;
                }
            }
            "redirect" => {
                if entry.forward_domain.as_deref().unwrap_or("").is_empty() {
                    routes_skipped += 1;
                    continue;
                }
            }
            "custom" => {
                let content = entry.custom_content.as_deref().unwrap_or("");
                if content.is_empty() {
                    routes_skipped += 1;
                    continue;
                }
                if entry.custom_content_type == "file"
                    && mellona_core::path_util::validate_file_path(content).is_err()
                {
                    routes_skipped += 1;
                    continue;
                }
            }
            _ => {
                routes_skipped += 1;
                continue;
            }
        }

        let exists = state.shared.routes.contains_key(&entry.domain);

        if exists && !overwrite {
            routes_skipped += 1;
            continue;
        }

        if entry.ssl_enabled
            && let (Some(cp), Some(kp)) = (&entry.cert_path, &entry.key_path)
        {
            match mellona_core::SharedState::load_cert(cp, kp) {
                Ok(parsed) => {
                    state.shared.certs.insert(entry.domain.clone(), parsed);
                }
                Err(e) => {
                    tracing::warn!(domain = %entry.domain, error = %e, "导入时证书加载失败");
                }
            }
        }

        if exists {
            routes_dao::update(&state.db, &entry.domain, &entry).await?;
        } else {
            routes_dao::insert(&state.db, &entry).await?;
        }
        state.shared.routes.insert(entry.domain.clone(), entry);
        routes_imported += 1;
    }

    for entry in req.data.streams {
        if entry.name.is_empty() {
            streams_skipped += 1;
            continue;
        }
        if entry.protocol != "tcp" && entry.protocol != "udp" {
            streams_skipped += 1;
            continue;
        }
        if entry.listen_port == 0 || entry.target_port == 0 {
            streams_skipped += 1;
            continue;
        }
        if validate_target_addr(&entry.target_addr).is_err() {
            streams_skipped += 1;
            continue;
        }

        let exists = state.shared.streams.contains_key(&entry.name);

        if exists && !overwrite {
            streams_skipped += 1;
            continue;
        }

        if exists {
            streams_dao::update(&state.db, &entry.name, &entry).await?;
        } else {
            streams_dao::insert(&state.db, &entry).await?;
        }
        state.shared.streams.insert(entry.name.clone(), entry);
        streams_imported += 1;
    }

    for item in req.data.settings {
        if SENSITIVE_SETTINGS.contains(&item.key.as_str()) {
            settings_skipped += 1;
            continue;
        }
        if !EXPORTABLE_SETTINGS.contains(&item.key.as_str()) {
            settings_skipped += 1;
            continue;
        }

        settings_dao::set(&state.db, &item.key, &item.value).await?;
        state.shared.set_setting(&item.key, &item.value);
        settings_imported += 1;
    }

    state
        .audit(
            "config_import",
            "system",
            &format!(
                "routes:{} streams:{} settings:{}",
                routes_imported, streams_imported, settings_imported
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({
        "ok": true,
        "routes_imported": routes_imported,
        "routes_skipped": routes_skipped,
        "streams_imported": streams_imported,
        "streams_skipped": streams_skipped,
        "settings_imported": settings_imported,
        "settings_skipped": settings_skipped
    })))
}
