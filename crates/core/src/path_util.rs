use std::path::Path;

const ALLOWED_CERT_DIRS: &[&str] = &[
    "/etc/certs",
    "/etc/letsencrypt/live",
    "/etc/letsencrypt/archive",
];

const ALLOWED_FILE_DIRS: &[&str] = &["/app/data/user", "/etc/mellona"];

pub fn validate_cert_path(path: &str) -> Result<(), String> {
    validate_path_in_allowed_dirs(path, ALLOWED_CERT_DIRS, "证书")
}

pub fn validate_file_path(path: &str) -> Result<(), String> {
    validate_path_in_allowed_dirs(path, ALLOWED_FILE_DIRS, "文件")
}

pub fn validate_resolved_file_path(path: &str) -> Result<(), String> {
    validate_resolved_path(path, ALLOWED_FILE_DIRS, "文件")
}

pub fn validate_resolved_cert_path(path: &str) -> Result<(), String> {
    validate_resolved_path(path, ALLOWED_CERT_DIRS, "证书")
}

fn validate_path_in_allowed_dirs(
    path: &str,
    allowed_dirs: &[&str],
    label: &str,
) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!("{}路径不能为空", label));
    }

    let path_obj = Path::new(path);

    for component in path_obj.components() {
        if let std::path::Component::ParentDir = component {
            return Err(format!("{}路径不允许包含 ..", label));
        }
    }

    let path_str = path_obj.to_string_lossy();
    let allowed = allowed_dirs.iter().any(|dir| path_str.starts_with(dir));

    if !allowed {
        return Err(format!(
            "{}路径必须在以下目录下: {}",
            label,
            allowed_dirs.join(", ")
        ));
    }

    Ok(())
}

fn validate_resolved_path(path: &str, allowed_dirs: &[&str], label: &str) -> Result<(), String> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(r) => r,
        Err(_) => {
            // 文件不存在时，对路径本身做前缀检查（而非解析后的路径）
            // 这适用于证书签发等文件尚未创建的场景
            let path_str = path;
            let allowed = allowed_dirs.iter().any(|dir| path_str.starts_with(dir));
            if !allowed {
                return Err(format!(
                    "{}路径必须在以下目录下: {}",
                    label,
                    allowed_dirs.join(", ")
                ));
            }
            // 检查路径中是否包含 ..
            if std::path::Path::new(path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(format!("{}路径不允许包含 ..", label));
            }
            return Ok(());
        }
    };
    let resolved_str = resolved.to_string_lossy();
    let allowed = allowed_dirs.iter().any(|dir| resolved_str.starts_with(dir));
    if !allowed {
        return Err(format!(
            "{}路径解析后不在允许目录内: {}",
            label, resolved_str
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etc_certs_allowed() {
        assert!(validate_cert_path("/etc/certs/example.com/fullchain.pem").is_ok());
        assert!(validate_cert_path("/etc/certs/user/example.com/fullchain.pem").is_ok());
    }

    #[test]
    fn test_letsencrypt_allowed() {
        assert!(validate_cert_path("/etc/letsencrypt/live/example.com/fullchain.pem").is_ok());
    }

    #[test]
    fn test_path_traversal_rejected() {
        assert!(validate_cert_path("/etc/certs/../etc/passwd").is_err());
    }

    #[test]
    fn test_arbitrary_path_rejected() {
        assert!(validate_cert_path("/tmp/evil.pem").is_err());
        assert!(validate_cert_path("/app/data/certs/example.com/fullchain.pem").is_err());
    }

    #[test]
    fn test_user_file_path_allowed() {
        assert!(validate_file_path("/app/data/user/error.html").is_ok());
        assert!(validate_file_path("/app/data/user/pages/50x.html").is_ok());
    }

    #[test]
    fn test_user_file_path_rejected() {
        assert!(validate_file_path("/tmp/evil.html").is_err());
        assert!(validate_file_path("/var/lib/mellona/error.html").is_err());
    }
}
