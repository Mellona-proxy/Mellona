use axum::Json;
use axum::extract::{Multipart, Path, State};
use maxminddb::geoip2::Country;
use maxminddb::{Reader, WithinOptions};
use mellona_core::CoreError;
use mellona_core::acl::AccessRule;
use mellona_core::credential::EncryptedCredential;
use mellona_core::state::MmdbReader;
use mellona_core::state::MmdbState;
use mellona_db::SqlitePool;
use mellona_db::dao::{access_rules_dao, route_acl_rules_dao, rule_groups_dao, settings_dao};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::error::ApiError;
use crate::extractors::RealIp;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct ImportGeoIpRequest {
    pub country_code: String,
    pub rule_type: String,
    pub name: Option<String>,
}

fn validate_rule_type(rule_type: &str) -> Result<(), CoreError> {
    let valid = ["whitelist", "blacklist"];
    if !valid.contains(&rule_type) {
        return Err(CoreError::BadRequest(format!(
            "rule_type 必须是以下之一: {}",
            valid.join(", ")
        )));
    }
    Ok(())
}

fn reload_mmdb_reader(state: &AppState, mmdb_path: &str) -> Result<(), CoreError> {
    let reader = unsafe { Reader::open_mmap(mmdb_path) }
        .map_err(|e| CoreError::Internal(format!("打开 mmdb 文件失败: {}", e)))?;
    let modified = std::fs::metadata(mmdb_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    state
        .shared
        .mmdb_state
        .store(Arc::new(Some(Arc::new(MmdbReader { reader, modified }))));
    Ok(())
}

pub async fn upload_mmdb(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut file_data: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| CoreError::BadRequest(format!("读取上传文件失败: {}", e)))?
    {
        let field_name = field.name().unwrap_or("").to_string();
        if field_name == "file" {
            file_data = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| CoreError::BadRequest(format!("读取文件内容失败: {}", e)))?
                    .to_vec(),
            );
        }
    }

    let data = file_data.ok_or_else(|| CoreError::BadRequest("未找到上传文件".to_string()))?;

    Reader::from_source(&data)
        .map_err(|e| CoreError::BadRequest(format!("无效的 MaxMind DB 文件: {}", e)))?;

    let data_dir = std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
    let mmdb_path = format!("{}/GeoLite2-Country.mmdb", data_dir);

    tokio::fs::write(&mmdb_path, &data)
        .await
        .map_err(|e| CoreError::Internal(format!("保存 mmdb 文件失败: {}", e)))?;

    reload_mmdb_reader(&state, &mmdb_path)?;

    {
        let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if let Err(e) = settings_dao::set(&state.db, "maxmind_last_auto_update", &now).await {
            tracing::warn!(error = %e, "GeoIP 更新时间记录失败");
        }
    }

    state
        .audit(
            "geoip_db_upload",
            "GeoLite2-Country.mmdb",
            &format!("size={}bytes", data.len()),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true, "size": data.len() })))
}

pub async fn status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let guard = state.shared.mmdb_state.load();
    match **guard {
        Some(ref mmdb_reader) => {
            let modified_str: String = {
                let dt: chrono::DateTime<chrono::Utc> = mmdb_reader.modified.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            };
            let data_dir =
                std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
            let path = format!("{}/GeoLite2-Country.mmdb", data_dir);
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            Ok(Json(json!({
                "loaded": true,
                "path": path,
                "size": size,
                "modified": modified_str,
            })))
        }
        None => Ok(Json(json!({ "loaded": false }))),
    }
}

pub async fn list_countries(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let guard = state.shared.mmdb_state.load();
    let mmdb_reader = (**guard).as_ref().ok_or_else(|| {
        CoreError::BadRequest("未上传 GeoIP 数据库，请先上传 mmdb 文件".to_string())
    })?;

    let mut countries: BTreeMap<String, String> = BTreeMap::new();
    let opts = WithinOptions::default().skip_empty_values();

    for result in mmdb_reader
        .reader
        .networks(opts)
        .map_err(|e| CoreError::Internal(format!("创建网络迭代器失败: {}", e)))?
    {
        let lookup = result.map_err(|e| CoreError::Internal(format!("遍历 mmdb 失败: {}", e)))?;

        if let Ok(Some(country)) = lookup.decode::<Country>()
            && let Some(code) = &country.country.iso_code
        {
            let name = country
                .country
                .names
                .simplified_chinese
                .or(country.country.names.english)
                .unwrap_or(code)
                .to_string();
            countries.entry(code.to_string()).or_insert(name);
        }
    }

    let list: Vec<serde_json::Value> = countries
        .iter()
        .map(|(code, name)| json!({ "code": code, "name": name }))
        .collect();

    Ok(Json(json!({ "countries": list, "total": list.len() })))
}

pub async fn import_country(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<ImportGeoIpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_rule_type(&body.rule_type)?;

    let country_code = body.country_code.to_uppercase();

    {
        let guard = state.shared.mmdb_state.load();
        if (**guard).is_none() {
            return Err(CoreError::BadRequest(
                "未上传 GeoIP 数据库，请先上传 mmdb 文件".to_string(),
            )
            .into());
        }
    }

    let name = body
        .name
        .unwrap_or_else(|| format!("{} ({})", country_code, country_code));

    let existing_geoip = access_rules_dao::list_by_source(&state.db, "geoip").await?;
    let duplicate = existing_geoip.iter().find(|r| {
        r.country_code.as_deref() == Some(&country_code) && r.rule_type == body.rule_type
    });

    if let Some(dup) = duplicate {
        let updated = AccessRule {
            id: dup.id,
            name: name.clone(),
            rule_type: body.rule_type.clone(),
            source: "geoip".to_string(),
            cidr: String::new(),
            country_code: Some(country_code.clone()),
            description: None,
            enabled: true,
        };

        access_rules_dao::update(&state.db, dup.id.unwrap_or(0), &updated).await?;

        state
            .rebuild_affected_rule_groups("ip_access", dup.id.unwrap_or(0))
            .await;
        state
            .rebuild_affected_domain_acl_rules("ip_access", dup.id.unwrap_or(0))
            .await;

        state
            .audit(
                "geoip_rule_update",
                &name,
                &format!("country={}, rule_type={}", country_code, body.rule_type),
                &ip.to_string(),
            )
            .await;

        return Ok(Json(json!({ "id": dup.id, "updated": true })));
    }

    let rule = AccessRule {
        id: None,
        name: name.clone(),
        rule_type: body.rule_type.clone(),
        source: "geoip".to_string(),
        cidr: String::new(),
        country_code: Some(country_code.clone()),
        description: None,
        enabled: true,
    };

    let id = access_rules_dao::insert(&state.db, &rule).await?;

    state.rebuild_affected_rule_groups("ip_access", id).await;
    state
        .rebuild_affected_domain_acl_rules("ip_access", id)
        .await;

    state
        .audit(
            "geoip_rule_import",
            &name,
            &format!("country={}, rule_type={}", country_code, body.rule_type),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "id": id })))
}

pub async fn list_geoip_rules(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = access_rules_dao::list_by_source(&state.db, "geoip").await?;

    let mut list = Vec::new();
    for r in &rules {
        let rid = r.id.unwrap_or(0);
        let direct = route_acl_rules_dao::count_by_rule(&state.db, "ip_access", rid)
            .await
            .unwrap_or(0);
        let group = rule_groups_dao::count_group_items_by_rule(&state.db, "ip_access", rid)
            .await
            .unwrap_or(0);
        list.push(json!({
            "id": r.id,
            "name": r.name,
            "rule_type": r.rule_type,
            "country_code": r.country_code,
            "enabled": r.enabled,
            "binding_count": direct + group,
        }));
    }

    Ok(Json(json!({ "rules": list })))
}

pub async fn delete_geoip_rule(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let existing = access_rules_dao::get_by_id(&state.db, id)
        .await
        .map_err(ApiError::from)?;

    if existing.source != "geoip" {
        return Err(CoreError::BadRequest("该规则不是 GeoIP 规则".to_string()).into());
    }

    let direct_count = route_acl_rules_dao::count_by_rule(&state.db, "ip_access", id)
        .await
        .unwrap_or(0);
    let group_count = rule_groups_dao::count_group_items_by_rule(&state.db, "ip_access", id)
        .await
        .unwrap_or(0);

    if direct_count > 0 || group_count > 0 {
        let mut refs = Vec::new();
        if direct_count > 0
            && let Ok(domains) =
                route_acl_rules_dao::list_domains_by_rule(&state.db, "ip_access", id).await
        {
            refs.push(format!("路由直接绑定: {}", domains.join(", ")));
        }
        if group_count > 0
            && let Ok(groups) =
                rule_groups_dao::list_groups_by_rule(&state.db, "ip_access", id).await
        {
            refs.push(format!("规则组引用: {}", groups.join(", ")));
        }
        return Err(CoreError::BadRequest(format!(
            "该规则正在被使用，无法删除。请先解绑后再删除。引用: {}",
            refs.join("; ")
        ))
        .into());
    }

    access_rules_dao::delete(&state.db, id).await?;

    state
        .audit(
            "geoip_rule_delete",
            &existing.name,
            &format!(
                "id={}, country={}",
                id,
                existing.country_code.unwrap_or_default()
            ),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

#[derive(Deserialize)]
pub struct SaveLicenseKeyRequest {
    pub account_id: String,
    pub license_key: String,
    pub auto_update_days: Option<u64>,
}

fn validate_license_key(key: &str) -> Result<(), CoreError> {
    let key = key.trim();
    if key.is_empty() {
        return Err(CoreError::BadRequest("License Key 不能为空".to_string()));
    }
    if key.len() < 8 || key.len() > 64 {
        return Err(CoreError::BadRequest(
            "License Key 长度无效（应为 8-64 位字母数字）".to_string(),
        ));
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(CoreError::BadRequest(
            "License Key 只能包含字母、数字和下划线".to_string(),
        ));
    }
    Ok(())
}

fn validate_account_id(id: &str) -> Result<(), CoreError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(CoreError::BadRequest("Account ID 不能为空".to_string()));
    }
    if id.is_empty() || id.len() > 32 {
        return Err(CoreError::BadRequest("Account ID 长度无效".to_string()));
    }
    if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(CoreError::BadRequest(
            "Account ID 只能包含字母和数字".to_string(),
        ));
    }
    Ok(())
}

pub async fn save_license_key(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
    Json(body): Json<SaveLicenseKeyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let account_id = body.account_id.trim().to_string();
    let key = body.license_key.trim().to_string();
    validate_account_id(&account_id)?;
    validate_license_key(&key)?;

    let encrypted_key = EncryptedCredential::encrypt(&key)?;
    let encrypted_account_id = EncryptedCredential::encrypt(&account_id)?;

    settings_dao::set(&state.db, "maxmind_license_key", encrypted_key.to_stored()).await?;
    settings_dao::set(
        &state.db,
        "maxmind_account_id",
        encrypted_account_id.to_stored(),
    )
    .await?;

    if let Some(days) = body.auto_update_days
        && days > 0
        && days < 365
    {
        settings_dao::set(&state.db, "maxmind_auto_update_days", &days.to_string()).await?;
    }

    state
        .audit(
            "geoip_maxmind_key_save",
            "maxmind_license_key",
            "key已更新",
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true })))
}

pub async fn get_license_key_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let encrypted_key = settings_dao::get(&state.db, "maxmind_license_key").await?;
    let encrypted_account_id = settings_dao::get(&state.db, "maxmind_account_id").await?;
    let configured = !encrypted_key.is_empty() && !encrypted_account_id.is_empty();

    let masked_key = if configured {
        match EncryptedCredential::from_stored(&encrypted_key) {
            Ok(cred) => cred.mask(),
            Err(_) => "****(解密失败)".to_string(),
        }
    } else {
        String::new()
    };

    let masked_account_id = if configured {
        match EncryptedCredential::from_stored(&encrypted_account_id) {
            Ok(cred) => cred.mask(),
            Err(_) => "****(解密失败)".to_string(),
        }
    } else {
        String::new()
    };

    let auto_update_days: u64 = settings_dao::get(&state.db, "maxmind_auto_update_days")
        .await
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7);

    let last_auto_update = settings_dao::get(&state.db, "maxmind_last_auto_update")
        .await
        .unwrap_or_default();

    Ok(Json(json!({
        "configured": configured,
        "masked_key": masked_key,
        "masked_account_id": masked_account_id,
        "auto_update_days": auto_update_days,
        "last_auto_update": last_auto_update,
    })))
}

pub async fn download_from_api(
    State(state): State<Arc<AppState>>,
    RealIp(ip): RealIp,
) -> Result<Json<serde_json::Value>, ApiError> {
    let encrypted_key = settings_dao::get(&state.db, "maxmind_license_key").await?;
    let encrypted_account_id = settings_dao::get(&state.db, "maxmind_account_id").await?;
    if encrypted_key.is_empty() || encrypted_account_id.is_empty() {
        return Err(
            CoreError::BadRequest("未配置 MaxMind License Key，请先保存".to_string()).into(),
        );
    }

    let size = do_download(&state.db).await?;

    let data_dir = std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
    let mmdb_path = format!("{}/GeoLite2-Country.mmdb", data_dir);
    reload_mmdb_reader(&state, &mmdb_path)?;

    {
        let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if let Err(e) = settings_dao::set(&state.db, "maxmind_last_auto_update", &now).await {
            tracing::warn!(error = %e, "GeoIP 更新时间记录失败");
        }
    }

    state
        .audit(
            "geoip_db_download",
            "GeoLite2-Country.mmdb",
            &format!("size={}bytes", size),
            &ip.to_string(),
        )
        .await;

    Ok(Json(json!({ "success": true, "size": size })))
}

async fn do_download(pool: &SqlitePool) -> Result<u64, CoreError> {
    let encrypted_key = settings_dao::get(pool, "maxmind_license_key").await?;
    let encrypted_account_id = settings_dao::get(pool, "maxmind_account_id").await?;
    if encrypted_key.is_empty() || encrypted_account_id.is_empty() {
        return Err(CoreError::Internal("未配置 MaxMind 凭据".to_string()));
    }

    let license_key = EncryptedCredential::from_stored(&encrypted_key)?.decrypt()?;
    let account_id = EncryptedCredential::from_stored(&encrypted_account_id)?.decrypt()?;

    let url =
        "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz";

    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| CoreError::Internal(format!("创建 HTTP 客户端失败: {}", e)))?
        .get(url)
        .basic_auth(&account_id, Some(&license_key))
        .send()
        .await
        .map_err(|e| CoreError::Internal(format!("请求 MaxMind API 失败: {}", e)))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(CoreError::Internal(format!(
            "MaxMind API 返回错误: {} - {}",
            status, body
        )));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| CoreError::Internal(format!("读取 MaxMind 下载数据失败: {}", e)))?;

    let byte_count = bytes.len() as u64;

    let cursor = std::io::Cursor::new(bytes.as_ref());
    let gz_decoder = flate2::read::GzDecoder::new(cursor);
    let mut archive = tar::Archive::new(gz_decoder);

    let data_dir = std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
    let mmdb_path = format!("{}/GeoLite2-Country.mmdb", data_dir);

    let mut found = false;
    for entry in archive
        .entries()
        .map_err(|e| CoreError::Internal(format!("解压 tar.gz 失败: {}", e)))?
    {
        let mut entry =
            entry.map_err(|e| CoreError::Internal(format!("读取 tar 条目失败: {}", e)))?;
        let path = entry
            .path()
            .map_err(|e| CoreError::Internal(format!("获取文件路径失败: {}", e)))?;
        if path.ends_with("GeoLite2-Country.mmdb") {
            entry
                .unpack(&mmdb_path)
                .map_err(|e| CoreError::Internal(format!("解压 mmdb 文件失败: {}", e)))?;
            found = true;
            break;
        }
    }

    if !found {
        return Err(CoreError::Internal(
            "压缩包中未找到 GeoLite2-Country.mmdb 文件".to_string(),
        ));
    }

    unsafe { Reader::open_mmap(&mmdb_path) }
        .map_err(|e| CoreError::Internal(format!("下载的 mmdb 文件无效: {}", e)))?;

    Ok(byte_count)
}

pub fn start_auto_update_task(pool: SqlitePool, mmdb_state: MmdbState, cancel: CancellationToken) {
    tokio::spawn(async move {
        let check_interval = Duration::from_secs(3600);
        let mut interval = tokio::time::interval(check_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(e) = run_auto_update(&pool, &mmdb_state).await {
                        tracing::warn!(error = %e, "GeoIP 自动更新失败");
                    }
                }
                _ = cancel.cancelled() => {
                    tracing::debug!("GeoIP 自动更新任务收到停机信号");
                    break;
                }
            }
        }
    });
    tracing::debug!("GeoIP 自动更新任务已启动");
}

async fn run_auto_update(pool: &SqlitePool, mmdb_state: &MmdbState) -> Result<(), CoreError> {
    let days_str = settings_dao::get(pool, "maxmind_auto_update_days")
        .await
        .unwrap_or_else(|_| "7".to_string());
    let days: u64 = days_str.parse().unwrap_or(7);
    if days == 0 {
        return Ok(());
    }

    let encrypted_key = settings_dao::get(pool, "maxmind_license_key").await?;
    if encrypted_key.is_empty() {
        return Ok(());
    }

    let last_update = settings_dao::get(pool, "maxmind_last_auto_update")
        .await
        .unwrap_or_default();

    if !last_update.is_empty()
        && let Ok(last) = chrono::NaiveDateTime::parse_from_str(&last_update, "%Y-%m-%d %H:%M:%S")
    {
        let now = chrono::Utc::now().naive_utc();
        let elapsed = now.signed_duration_since(last);
        if elapsed.num_seconds() < (days as i64) * 86400 {
            return Ok(());
        }
    }

    tracing::debug!(days = days, "开始 GeoIP 自动更新");

    match do_download(pool).await {
        Ok(size) => {
            let data_dir =
                std::env::var("MELLONA_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
            let mmdb_path = format!("{}/GeoLite2-Country.mmdb", data_dir);
            if let Ok(reader) = unsafe { Reader::open_mmap(&mmdb_path) } {
                let modified = std::fs::metadata(&mmdb_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                mmdb_state.store(Arc::new(Some(Arc::new(MmdbReader { reader, modified }))));
            }
            let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
            settings_dao::set(pool, "maxmind_last_auto_update", &now).await?;
            tracing::info!(size_bytes = size, "GeoIP 自动更新完成");
            Ok(())
        }
        Err(e) => {
            tracing::warn!(error = %e, "GeoIP 自动更新下载失败");
            Err(e)
        }
    }
}
