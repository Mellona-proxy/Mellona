use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

/// 缓存条目：包含完整的 HTTP 响应
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CacheEntry {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub expires_at: SystemTime,
}

/// 磁盘文件包装：包含原始 key 用于启动时重建索引
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheFileWrapper {
    key: String,
    entry: CacheEntry,
}

/// 单个路由的缓存配置
#[derive(Clone, Debug, Default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub ttl_seconds: u32,
    /// 缓存路径前缀过滤（空表示缓存所有匹配的静态资源）
    pub path_prefixes: Vec<String>,
    /// 路由路径前缀（当前 SNI 级为空，未来路径级路由为如 "/api/"）
    pub route_path_prefix: String,
}

/// 缓存策略表：key = "domain|route_path_prefix"
/// 当前 SNI 级路由 key 格式为 "example.com|"
/// 未来路径级路由 key 格式为 "example.com|/api/"
pub type CachePolicyTable = Arc<DashMap<String, CacheConfig>>;

/// 路径级缓存索引：domain → 按长度降序排列的路径前缀列表
/// 用于 find_cache_policy 的最长前缀匹配，避免全量遍历
pub type CachePathIndex = Arc<DashMap<String, Vec<String>>>;

/// 生成缓存策略表的组合键
pub fn make_policy_key(domain: &str, route_path_prefix: &str) -> String {
    format!("{}|{}", domain, route_path_prefix)
}

/// 重建某个 domain 的路径索引（在 reload_location_rules 时调用）
pub fn rebuild_path_index(policies: &CachePolicyTable, index: &CachePathIndex, domain: &str) {
    let prefix_key = format!("{}|/", domain);
    let mut paths: Vec<String> = Vec::new();
    for item in policies.iter() {
        let key = item.key();
        if key.starts_with(&prefix_key) {
            if let Some(pipe_pos) = key.find('|') {
                let key_path = &key[pipe_pos + 1..];
                if !key_path.is_empty() {
                    paths.push(key_path.to_string());
                }
            }
        }
    }
    // 按长度降序排列，最长前缀优先匹配
    paths.sort_by(|a, b| b.len().cmp(&a.len()));
    if paths.is_empty() {
        index.remove(domain);
    } else {
        index.insert(domain.to_string(), paths);
    }
}

/// 从策略表中查找匹配的缓存配置
/// 查找顺序：先找路径级最长前缀匹配，再回退到 SNI 级
/// 使用 CachePathIndex 避免全量遍历，O(k) 其中 k 为该 domain 的路径级规则数
pub fn find_cache_policy<'a>(
    policies: &'a CachePolicyTable,
    path_index: &CachePathIndex,
    domain: &str,
    path: &str,
) -> Option<dashmap::mapref::one::Ref<'a, String, CacheConfig>> {
    // 路径级匹配：使用索引，按长度降序遍历，第一个匹配即为最长前缀
    if let Some(paths) = path_index.get(domain) {
        for prefix in paths.value().iter() {
            if path.starts_with(prefix.as_str()) {
                let key = make_policy_key(domain, prefix);
                if let Some(r) = policies.get(&key) {
                    return Some(r);
                }
            }
        }
    }

    // 回退到 SNI 级策略
    let sni_key = make_policy_key(domain, "");
    policies.get(&sni_key)
}

/// 内存索引：cache_key → 磁盘文件路径
type IndexMap = DashMap<String, PathBuf>;

/// 缓存目录最大容量（字节），默认 512MB
const DEFAULT_MAX_CACHE_BYTES: u64 = 512 * 1024 * 1024;

/// 磁盘缓存存储
pub struct DiskCache {
    cache_dir: PathBuf,
    index: IndexMap,
    max_bytes: u64,
    current_bytes: AtomicU64,
}

impl DiskCache {
    pub fn new(cache_dir: &str) -> std::io::Result<Self> {
        let path = PathBuf::from(cache_dir);
        fs::create_dir_all(&path)?;
        let mut cache = Self {
            cache_dir: path,
            index: IndexMap::new(),
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            current_bytes: AtomicU64::new(0),
        };
        // 启动时重建索引并清理过期条目
        cache.rebuild_index_and_cleanup();
        Ok(cache)
    }

    /// 生成缓存键：domain + path
    /// 预留扩展：未来路径级路由可以直接用完整 path 作为 key
    pub fn make_key(domain: &str, path: &str) -> String {
        format!("{}{}", domain, path)
    }

    /// 获取缓存条目（惰性删除过期条目）
    pub fn get(&self, key: &str) -> Option<CacheEntry> {
        if let Some(file_path) = self.index.get(key) {
            let file_path = file_path.value();
            if let Ok(data) = fs::read(file_path)
                && let Ok(wrapper) = bincode::deserialize::<CacheFileWrapper>(&data)
            {
                if wrapper.entry.expires_at > SystemTime::now() {
                    return Some(wrapper.entry);
                }
                // 过期了，删除文件和索引
                let file_size = data.len() as u64;
                let _ = fs::remove_file(file_path);
                self.index.remove(key);
                self.current_bytes.fetch_sub(file_size, Ordering::Relaxed);
            }
        }
        None
    }

    /// 存储缓存条目（写时检查容量，超限则清理最旧条目）
    pub fn set(&self, key: &str, entry: &CacheEntry) {
        // 生成文件名：key 的 hash
        let file_name = format!("{:x}", sha2::Sha256::digest(key.as_bytes()));
        let file_path = self.cache_dir.join(&file_name);

        let wrapper = CacheFileWrapper {
            key: key.to_string(),
            entry: entry.clone(),
        };

        if let Ok(data) = bincode::serialize(&wrapper) {
            // 写入前检查容量
            let data_len = data.len() as u64;
            if self.current_bytes.load(Ordering::Relaxed) + data_len > self.max_bytes {
                self.evict_oldest(data_len);
            }
            if let Err(e) = fs::write(&file_path, data) {
                tracing::warn!(key = %key, error = %e, "缓存写入磁盘失败");
            } else {
                self.current_bytes.fetch_add(data_len, Ordering::Relaxed);
            }
            self.index.insert(key.to_string(), file_path);
        }
    }

    /// 删除缓存条目
    pub fn remove(&self, key: &str) {
        if let Some((_, file_path)) = self.index.remove(key) {
            if let Ok(metadata) = fs::metadata(&file_path) {
                self.current_bytes
                    .fetch_sub(metadata.len(), Ordering::Relaxed);
            }
            let _ = fs::remove_file(&file_path);
        }
    }

    /// 启动时重建索引并清理过期条目
    fn rebuild_index_and_cleanup(&mut self) {
        let read_dir = match fs::read_dir(&self.cache_dir) {
            Ok(d) => d,
            Err(_) => return,
        };

        let mut total_bytes: u64 = 0;

        for entry in read_dir.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Ok(data) = fs::read(&path) {
                if let Ok(wrapper) = bincode::deserialize::<CacheFileWrapper>(&data) {
                    if wrapper.entry.expires_at <= SystemTime::now() {
                        // 过期，直接删除
                        let _ = fs::remove_file(&path);
                    } else {
                        // 未过期，用存储的 key 重建索引
                        total_bytes += data.len() as u64;
                        self.index.insert(wrapper.key, path);
                    }
                } else {
                    // 无法反序列化（旧格式或损坏），删除
                    let _ = fs::remove_file(&path);
                }
            }
        }

        self.current_bytes.store(total_bytes, Ordering::Relaxed);
    }

    /// 淘汰最旧的缓存条目，直到腾出足够空间
    fn evict_oldest(&self, needed_bytes: u64) {
        let mut entries: Vec<(String, SystemTime, u64)> = Vec::new();

        for item in self.index.iter() {
            let key = item.key().clone();
            let file_path = item.value().clone();
            if let Ok(data) = fs::read(&file_path)
                && let Ok(wrapper) = bincode::deserialize::<CacheFileWrapper>(&data)
            {
                let file_size = data.len() as u64;
                entries.push((key, wrapper.entry.expires_at, file_size));
            }
        }

        // 按过期时间排序（最快过期的先淘汰）
        entries.sort_by_key(|e| e.1);

        let mut freed: u64 = 0;
        for (key, _, size) in entries {
            if freed >= needed_bytes {
                break;
            }
            self.remove(&key);
            freed += size;
        }
    }
}

/// 判断是否为可缓存的静态资源 MIME 类型
pub fn is_cacheable_content_type(content_type: &str) -> bool {
    let ct = content_type.to_lowercase();
    ct.starts_with("text/css")
        || ct.starts_with("application/javascript")
        || ct.starts_with("application/x-javascript")
        || ct.starts_with("text/javascript")
        || ct.starts_with("image/")
        || ct.starts_with("font/")
        || ct.starts_with("application/font")
        || ct.starts_with("application/vnd.ms-fontobject")
        || ct.starts_with("application/octet-stream")
        || ct.starts_with("image/svg+xml")
}

/// 判断路径是否为静态资源（通过后缀快速判断）
pub fn is_static_asset(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".css")
        || path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".gif")
        || path.ends_with(".ico")
        || path.ends_with(".svg")
        || path.ends_with(".woff")
        || path.ends_with(".woff2")
        || path.ends_with(".ttf")
        || path.ends_with(".eot")
        || path.ends_with(".webp")
        || path.ends_with(".avif")
}

/// 检查路径是否匹配缓存路径前缀
pub fn matches_path_prefix(path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    prefixes.iter().any(|prefix| path.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // ── DiskCache 测试 ──────────────────────────────────────────────

    fn make_temp_cache_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn test_disk_cache_set_and_get() {
        let dir = make_temp_cache_dir();
        let cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();

        let entry = CacheEntry {
            status: 200,
            headers: vec![("content-type".to_string(), "text/html".to_string())]
                .into_iter()
                .collect(),
            body: b"hello world".to_vec(),
            expires_at: SystemTime::now() + Duration::from_secs(300),
        };

        cache.set("example.com/index.html", &entry);

        let retrieved = cache.get("example.com/index.html");
        assert!(retrieved.is_some());
        let r = retrieved.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello world");
        assert_eq!(r.headers.get("content-type").unwrap(), "text/html");
    }

    #[test]
    fn test_disk_cache_get_expired() {
        let dir = make_temp_cache_dir();
        let cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();

        let entry = CacheEntry {
            status: 200,
            headers: HashMap::new(),
            body: b"expired".to_vec(),
            expires_at: SystemTime::now() - Duration::from_secs(1), // 已过期
        };

        cache.set("example.com/expired", &entry);

        // 过期条目应返回 None 并被清理
        let retrieved = cache.get("example.com/expired");
        assert!(retrieved.is_none());
    }

    #[test]
    fn test_disk_cache_remove() {
        let dir = make_temp_cache_dir();
        let cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();

        let entry = CacheEntry {
            status: 200,
            headers: HashMap::new(),
            body: b"to-remove".to_vec(),
            expires_at: SystemTime::now() + Duration::from_secs(300),
        };

        cache.set("example.com/remove", &entry);
        assert!(cache.get("example.com/remove").is_some());

        cache.remove("example.com/remove");
        assert!(cache.get("example.com/remove").is_none());
    }

    #[test]
    fn test_disk_cache_get_nonexistent() {
        let dir = make_temp_cache_dir();
        let cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();
        assert!(cache.get("nonexistent").is_none());
    }

    #[test]
    fn test_disk_cache_overwrite() {
        let dir = make_temp_cache_dir();
        let cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();

        let entry_v1 = CacheEntry {
            status: 200,
            headers: HashMap::new(),
            body: b"version1".to_vec(),
            expires_at: SystemTime::now() + Duration::from_secs(300),
        };
        let entry_v2 = CacheEntry {
            status: 301,
            headers: HashMap::new(),
            body: b"version2".to_vec(),
            expires_at: SystemTime::now() + Duration::from_secs(300),
        };

        cache.set("example.com/overwrite", &entry_v1);
        cache.set("example.com/overwrite", &entry_v2);

        let retrieved = cache.get("example.com/overwrite").unwrap();
        assert_eq!(retrieved.status, 301);
        assert_eq!(retrieved.body, b"version2");
    }

    #[test]
    fn test_disk_cache_rebuild_index_on_startup() {
        let dir = make_temp_cache_dir();
        let dir_path = dir.path().to_str().unwrap().to_string();

        // 写入缓存
        {
            let cache = DiskCache::new(&dir_path).unwrap();
            let entry = CacheEntry {
                status: 200,
                headers: HashMap::new(),
                body: b"persisted".to_vec(),
                expires_at: SystemTime::now() + Duration::from_secs(300),
            };
            cache.set("example.com/persist", &entry);
        }

        // 重新打开缓存，索引应从磁盘重建
        {
            let cache = DiskCache::new(&dir_path).unwrap();
            let retrieved = cache.get("example.com/persist");
            assert!(retrieved.is_some());
            assert_eq!(retrieved.unwrap().body, b"persisted");
        }
    }

    #[test]
    fn test_disk_cache_rebuild_cleans_expired() {
        let dir = make_temp_cache_dir();
        let dir_path = dir.path().to_str().unwrap().to_string();

        // 写入一个过期条目
        {
            let cache = DiskCache::new(&dir_path).unwrap();
            let entry = CacheEntry {
                status: 200,
                headers: HashMap::new(),
                body: b"expired-on-rebuild".to_vec(),
                expires_at: SystemTime::now() - Duration::from_secs(1),
            };
            cache.set("example.com/expired-rebuild", &entry);
        }

        // 重新打开缓存，过期条目应在重建时被清理
        {
            let cache = DiskCache::new(&dir_path).unwrap();
            assert!(cache.get("example.com/expired-rebuild").is_none());
        }
    }

    #[test]
    fn test_disk_cache_eviction() {
        let dir = make_temp_cache_dir();
        let mut cache = DiskCache::new(dir.path().to_str().unwrap()).unwrap();
        // 设置很小的容量限制
        cache.max_bytes = 200;

        let entry = CacheEntry {
            status: 200,
            headers: HashMap::new(),
            body: vec![0u8; 100],
            expires_at: SystemTime::now() + Duration::from_secs(300),
        };

        // 写入多个条目，超出容量限制
        cache.set("key1", &entry);
        cache.set("key2", &entry);
        cache.set("key3", &entry);

        // 至少有一个条目应该被淘汰
        let count = [
            cache.get("key1").is_some(),
            cache.get("key2").is_some(),
            cache.get("key3").is_some(),
        ]
        .iter()
        .filter(|&&x| x)
        .count();
        assert!(count < 3, "应有条目被淘汰");
    }

    #[test]
    fn test_disk_cache_make_key() {
        assert_eq!(
            DiskCache::make_key("example.com", "/path"),
            "example.com/path"
        );
        assert_eq!(DiskCache::make_key("example.com", "/"), "example.com/");
    }

    // ── 辅助函数测试 ──────────────────────────────────────────────

    #[test]
    fn test_is_cacheable_content_type() {
        assert!(is_cacheable_content_type("text/css"));
        assert!(is_cacheable_content_type("application/javascript"));
        assert!(is_cacheable_content_type("image/png"));
        assert!(is_cacheable_content_type("font/woff2"));
        assert!(is_cacheable_content_type("image/svg+xml"));
        assert!(!is_cacheable_content_type("text/html"));
        assert!(!is_cacheable_content_type("application/json"));
    }

    #[test]
    fn test_is_static_asset() {
        assert!(is_static_asset("/style.css"));
        assert!(is_static_asset("/app.js"));
        assert!(is_static_asset("/logo.png"));
        assert!(is_static_asset("/icon.svg"));
        assert!(is_static_asset("/font.woff2"));
        assert!(!is_static_asset("/api/data"));
        assert!(!is_static_asset("/page.html"));
    }

    #[test]
    fn test_matches_path_prefix() {
        let prefixes: Vec<String> = vec!["/static/".to_string(), "/assets/".to_string()];
        assert!(matches_path_prefix("/static/css/style.css", &prefixes));
        assert!(matches_path_prefix("/assets/logo.png", &prefixes));
        assert!(!matches_path_prefix("/api/data", &prefixes));

        // 空前缀列表匹配所有路径
        let empty: Vec<String> = vec![];
        assert!(matches_path_prefix("/anything", &empty));
    }

    #[test]
    fn test_make_policy_key() {
        assert_eq!(make_policy_key("example.com", ""), "example.com|");
        assert_eq!(make_policy_key("example.com", "/api/"), "example.com|/api/");
    }

    #[test]
    fn test_find_cache_policy() {
        let policies: CachePolicyTable = Arc::new(DashMap::new());
        let path_index: CachePathIndex = Arc::new(DashMap::new());
        policies.insert(
            make_policy_key("example.com", ""),
            CacheConfig {
                enabled: true,
                ttl_seconds: 3600,
                path_prefixes: vec![],
                route_path_prefix: String::new(),
            },
        );

        // SNI 级匹配
        assert!(find_cache_policy(&policies, &path_index, "example.com", "/any").is_some());
        // 无匹配
        assert!(find_cache_policy(&policies, &path_index, "other.com", "/any").is_none());
    }

    #[test]
    fn test_find_cache_policy_path_level() {
        let policies: CachePolicyTable = Arc::new(DashMap::new());
        let path_index: CachePathIndex = Arc::new(DashMap::new());

        // SNI 级：缓存关闭
        policies.insert(
            make_policy_key("example.com", ""),
            CacheConfig {
                enabled: false,
                ttl_seconds: 3600,
                path_prefixes: vec![],
                route_path_prefix: String::new(),
            },
        );
        // 路径级 /admin：缓存开启
        policies.insert(
            make_policy_key("example.com", "/admin"),
            CacheConfig {
                enabled: true,
                ttl_seconds: 7200,
                path_prefixes: vec![],
                route_path_prefix: "/admin".to_string(),
            },
        );
        // 路径级 /admin/api：缓存开启，TTL 更短
        policies.insert(
            make_policy_key("example.com", "/admin/api"),
            CacheConfig {
                enabled: true,
                ttl_seconds: 1800,
                path_prefixes: vec![],
                route_path_prefix: "/admin/api".to_string(),
            },
        );

        // 重建索引
        rebuild_path_index(&policies, &path_index, "example.com");

        // /admin/api 匹配最长前缀 /admin/api
        let r =
            find_cache_policy(&policies, &path_index, "example.com", "/admin/api/users").unwrap();
        assert_eq!(r.value().ttl_seconds, 1800);

        // /admin/dashboard 匹配 /admin
        let r =
            find_cache_policy(&policies, &path_index, "example.com", "/admin/dashboard").unwrap();
        assert_eq!(r.value().ttl_seconds, 7200);

        // /other 回退到 SNI 级
        let r = find_cache_policy(&policies, &path_index, "example.com", "/other").unwrap();
        assert!(!r.value().enabled);
    }
}
