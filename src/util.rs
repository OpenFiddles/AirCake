use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub const VERSION: &str = "0.1.0";
pub const DEFAULT_INDEX: &str = "github:OpenFiddles/Flairium-KDE@main";
pub const PACKAGE_PREFIX: &str = "packages";
pub const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PACKAGE_FILES: usize = 10000;
pub const LOCK_STALE_SECONDS: f64 = 6.0 * 60.0 * 60.0;
pub const CACHE_TTL: f64 = 24.0 * 3600.0;

pub const TRUST_WARNING: &str = "[AirCake] WARNING: you are trusting this source's packages. aircake checks the index signature against its trusted keys, verifies hashes and never runs install scripts, but the programs themselves come from that source.";

pub const COMMANDS: &[&str] = &[
    "init", "update", "install", "remove", "upgrade", "outdated", "autoremove", "info",
    "installed", "verify", "list", "search", "change", "source", "fetch", "index", "keys",
    "keygen", "completion",
];

pub fn root_prefix() -> PathBuf {
    match std::env::var("AIRCAKE_ROOT") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("/"),
    }
}

#[derive(Clone, Debug)]
pub struct Paths {
    pub base: PathBuf,
    pub db: PathBuf,
    pub manifest: PathBuf,
    pub lock: PathBuf,
    pub writer_lock: PathBuf,
    pub journal: PathBuf,
    pub transaction_dir: PathBuf,
    pub staging: PathBuf,
    pub packages: PathBuf,
    pub system: PathBuf,
    pub install: PathBuf,
    pub bin: PathBuf,
    pub config: PathBuf,
    pub sources: PathBuf,
    pub aircake_dir: PathBuf,
    pub trusted_keys: PathBuf,
    pub index_cache: PathBuf,
}

pub fn paths() -> Paths {
    let root = root_prefix();
    let base = root.join("var/lib/aircake");
    let install = root.join("usr/local");
    let config = match std::env::var("AIRCAKE_CONF") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => root.join("etc/aircake.conf"),
    };
    Paths {
        db: base.join("db.json"),
        manifest: base.join("aircake.json"),
        lock: base.join("aircake-lock.json"),
        writer_lock: base.join("writer.lock"),
        journal: base.join("transaction.json"),
        transaction_dir: base.join("transaction"),
        staging: base.join("staging"),
        packages: root.join("opt/aircake"),
        install: install.clone(),
        bin: install.join("bin"),
        config,
        sources: root.join("etc/aircake/sources.json"),
        aircake_dir: root.join("etc/aircake"),
        trusted_keys: root.join("etc/aircake/trusted-keys"),
        index_cache: base.join("index-cache.json"),
        system: root,
        base,
    }
}

pub fn read_config_at(path: &Path) -> BTreeMap<String, String> {
    let mut config = BTreeMap::new();
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return config,
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap();
        let key = key.trim().to_lowercase();
        let mut value = value.trim().trim_matches('"').trim_matches('\'').trim().to_string();
        if key == "trusted_key" {
            if let Some(old) = config.get(&key) {
                value = format!("{},{}", old, value);
            }
        }
        config.insert(key, value);
    }
    config
}

pub fn read_config() -> BTreeMap<String, String> {
    read_config_at(&paths().config)
}

pub fn load_json(path: &Path, default: Value) -> Value {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or(default),
        Err(_) => default,
    }
}

pub fn save_json(path: &Path, data: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let text = serde_json::to_string_pretty(data).map_err(|e| e.to_string())? + "\n";
    fs::write(&tmp, text).map_err(|e| format!("{}: {}", tmp.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn fsync_dir(path: &Path) {
    if let Ok(dir) = fs::File::open(path) {
        let _ = dir.sync_all();
    }
}

pub fn fsync_path(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            fsync_dir(path);
        } else if let Ok(f) = fs::File::open(path) {
            let _ = f.sync_all();
        }
    }
}

pub fn write_json_durable(path: &Path, data: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
    }
    let file_name = path.file_name().unwrap().to_string_lossy().to_string();
    let tmp = path.with_file_name(format!("{}.tmp", file_name));
    let text = serde_json::to_string_pretty(data).map_err(|e| e.to_string())? + "\n";
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("{}: {}", tmp.display(), e))?;
        f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("{}: {}", path.display(), e))?;
    if let Some(parent) = path.parent() {
        fsync_dir(parent);
    }
    Ok(())
}

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_lower(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if getrandom::getrandom(&mut buf).is_err() {
        // Fallback: should not be needed on Linux.
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut x = t.as_nanos() as u64 ^ (std::process::id() as u64) << 32;
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
    buf
}

pub fn machine() -> String {
    std::env::consts::ARCH.to_string()
}

/// Python difflib.get_close_matches(name, sorted(candidates), n=3, cutoff=0.6).
pub fn close_matches(word: &str, candidates: &[String], n: usize, cutoff: f64) -> Vec<String> {
    fn ratio(a: &str, b: &str) -> f64 {
        if a.is_empty() && b.is_empty() {
            return 1.0;
        }
        let aa: Vec<char> = a.chars().collect();
        let bb: Vec<char> = b.chars().collect();
        let mut dp = vec![vec![0usize; bb.len() + 1]; aa.len() + 1];
        for i in 1..=aa.len() {
            for j in 1..=bb.len() {
                dp[i][j] = if aa[i - 1] == bb[j - 1] {
                    dp[i - 1][j - 1] + 1
                } else {
                    dp[i - 1][j].max(dp[i][j - 1])
                };
            }
        }
        let m = dp[aa.len()][bb.len()];
        2.0 * m as f64 / (aa.len() + bb.len()) as f64
    }
    // Python sorts by (ratio descending, candidate), with stability details.
    let mut scored: Vec<(f64, String)> = candidates
        .iter()
        .map(|c| (ratio(word, c), c.clone()))
        .filter(|(r, _)| *r >= cutoff)
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
    scored.into_iter().take(n).map(|(_, s)| s).collect()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn ensure_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn chmod(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let rc = unsafe { libc::chown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(format!("PermissionError: {}", path.display()));
        }
        return Err(format!("{}: {}", path.display(), err));
    }
    Ok(())
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn to_json_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}
