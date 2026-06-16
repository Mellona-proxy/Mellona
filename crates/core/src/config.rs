use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub db_path: PathBuf,
    pub api_listen_addr: String,
    pub http_listen_addr: String,
    pub https_listen_addr: String,
    pub log_level: String,
    pub log_json: bool,
    pub log_lang: String,
}

impl AppConfig {
    pub fn load() -> Self {
        let base = std::env::var("MELLONA_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/app/data"));

        let log_lang = std::env::var("MELLONA_LOG_LANG").unwrap_or_else(|_| "zh".to_string());

        Self {
            db_path: std::env::var("MELLONA_DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| base.join("mellona.db")),

            api_listen_addr: std::env::var("MELLONA_API_ADDR")
                .unwrap_or_else(|_| ":::9000".to_string()),

            http_listen_addr: std::env::var("MELLONA_HTTP_ADDR")
                .unwrap_or_else(|_| ":::80".to_string()),

            https_listen_addr: std::env::var("MELLONA_HTTPS_ADDR")
                .unwrap_or_else(|_| ":::443".to_string()),

            log_level: std::env::var("MELLONA_LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),

            log_json: std::env::var("MELLONA_LOG_JSON")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),

            log_lang: if log_lang == "zh" || log_lang == "en" {
                log_lang
            } else {
                "en".to_string()
            },
        }
    }
}
