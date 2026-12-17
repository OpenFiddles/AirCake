use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::util::{
    fsync_dir, hex_encode, load_json, machine, now_secs, paths, random_bytes, root_prefix,
    save_json, LOCK_STALE_SECONDS,
};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct FileRecord {
    pub path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub mode: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct LinkRecord {
    pub path: String,
    #[serde(default = "default_symlink")]
    pub kind: String,
    #[serde(default)]
    pub target: String,
}

fn default_symlink() -> String {
    "symlink".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ConffileRecord {
    pub path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
}

fn default_one() -> i64 {
    1
}
fn default_scope() -> String {
    "local".into()
}
fn default_requires() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct PackageRecord {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default = "default_one")]
    pub release: i64,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_main_name")]
    pub source_name: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub archive_sha256: String,
    #[serde(default = "default_requires")]
    pub requires: BTreeMap<String, String>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub files: Vec<FileRecord>,
    #[serde(default)]
    pub links: Vec<LinkRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conffiles: Option<Vec<ConffileRecord>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggers: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<Value>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_main_name() -> String {
    "main".into()
}

impl PackageRecord {
    pub fn package_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for f in &self.files {
            out.push(f.path.clone());
        }
        for l in &self.links {
            out.push(l.path.clone());
        }
        out
    }

    pub fn provides_names(&self) -> Vec<String> {
        self.provides
            .iter()
            .map(|p| crate::meta::split_provide(p).0)
            .collect()
    }

    pub fn conffile_for(&self, path: &str) -> Option<&ConffileRecord> {
        self.conffiles
            .as_ref()
            .and_then(|c| c.iter().find(|x| x.path == path))
    }
}

pub fn parse_mode(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().map(|x| x as u32),
        Value::String(s) => {
            let s = s.trim();
            let stripped = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")).unwrap_or(s);
            u32::from_str_radix(stripped, 8).ok()
        }
        _ => None,
    }
}

pub fn db_packages_value(packages: &BTreeMap<String, PackageRecord>) -> Result<Value, String> {
    serde_json::to_value(packages).map_err(|e| e.to_string())
}

pub fn save_db(packages: &BTreeMap<String, PackageRecord>) -> Result<(), String> {
    let p = paths();
    let data = json!({"format": 2, "packages": db_packages_value(packages)?});
    save_json(&p.db, &data)
}

pub fn load_db() -> Result<BTreeMap<String, PackageRecord>, String> {
    let p = paths();
    let data = load_json(&p.db, json!({"packages": {}}));
    let packages: BTreeMap<String, PackageRecord> = data
        .get("packages")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("{}: {}", p.db.display(), e))?
        .unwrap_or_default();
    if !packages.is_empty() {
        return Ok(packages);
    }
    migrate_v1_lock()
}

fn migrate_v1_lock() -> Result<BTreeMap<String, PackageRecord>, String> {
    let p = paths();
    let lock = load_json(&p.lock, json!({"packages": {}}));
    let lock_packages = lock.get("packages").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let mut packages: BTreeMap<String, PackageRecord> = BTreeMap::new();
    for (key, record_val) in lock_packages {
        let record = match record_val.as_object() {
            Some(o) => o,
            None => continue,
        };
        let mut name = record
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| key.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string());
        let mut version = record.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if version.is_empty() {
            let rel = key.split(':').next_back().unwrap_or("");
            let meta_path = p.packages.join(rel).join("package.json");
            let meta = load_json(&meta_path, json!({}));
            version = meta
                .get("version")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "0".into());
            if let Some(n) = meta.get("name").and_then(|v| v.as_str()) {
                name = n.to_string();
            }
        }
        let mut files = Vec::new();
        if let Some(arr) = record.get("files").and_then(|v| v.as_array()) {
            for raw in arr {
                let raw = match raw.as_str() {
                    Some(s) => s,
                    None => continue,
                };
                let dest = PathBuf::from(raw);
                if !dest.is_absolute() || dest.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                    continue;
                }
                let on_disk = root_prefix().join(raw.trim_start_matches('/'));
                let mut digest = String::new();
                let mut mode = Value::String("0644".into());
                let mut uid = None;
                let mut gid = None;
                if on_disk.is_file() {
                    if let Ok(st) = fs::metadata(&on_disk) {
                        if let Ok(bytes) = fs::read(&on_disk) {
                            digest = hex_encode(&Sha256::digest(&bytes));
                        }
                        mode = Value::String(format!("0o{:o}", st.mode() & 0o7777));
                        uid = Some(st.uid() as i64);
                        gid = Some(st.gid() as i64);
                    }
                }
                files.push(FileRecord {
                    path: on_disk.to_string_lossy().to_string(),
                    sha256: digest,
                    mode,
                    uid,
                    gid,
                });
            }
        }
        let ref_ = record.get("ref").and_then(|v| v.as_str()).unwrap_or("main");
        let source = format!("{}@{}", key, ref_);
        let mut rec = PackageRecord {
            name: name.clone(),
            version,
            release: 1,
            scope: "local".into(),
            source,
            url: String::new(),
            source_name: "main".into(),
            commit: record.get("commit").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            archive_sha256: record.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            requires: BTreeMap::new(),
            provides: Vec::new(),
            reason: "explicit".into(),
            files,
            links: Vec::new(),
            conffiles: None,
            hooks: None,
            triggers: None,
            users: None,
            groups: None,
            extra: Map::new(),
        };
        rec.extra.insert("migrated_from".into(), json!("v1-lock"));
        packages.insert(name, rec);
    }
    if !packages.is_empty() {
        save_db(&packages)?;
    }
    Ok(packages)
}

pub fn sync_compat_files(packages: &BTreeMap<String, PackageRecord>) -> Result<(), String> {
    let p = paths();
    let mut manifest = load_json(
        &p.manifest,
        json!({
            "os": "FlairiumOS",
            "de": "Plasma6",
            "libc": "musl",
            "arch": machine(),
            "dependencies": {}
        }),
    );
    if !manifest.is_object() {
        manifest = json!({
            "os": "FlairiumOS", "de": "Plasma6", "libc": "musl",
            "arch": machine(), "dependencies": {}
        });
    }
    let mut deps = Map::new();
    let mut lock_packages = Map::new();
    for rec in packages.values() {
        let source = if rec.source.is_empty() { rec.name.clone() } else { rec.source.clone() };
        let (key_raw, ref_raw) = match source.rfind('@') {
            Some(i) => (source[..i].to_string(), source[i + 1..].to_string()),
            None => (String::new(), source.clone()),
        };
        let key = if key_raw.is_empty() { source.clone() } else { key_raw };
        let ref_ = if ref_raw.is_empty() { "main".to_string() } else { ref_raw };
        deps.insert(key.clone(), Value::String(ref_.clone()));
        lock_packages.insert(
            key,
            json!({
                "name": rec.name,
                "version": rec.version,
                "ref": ref_,
                "commit": rec.commit,
                "sha256": rec.archive_sha256,
                "files": rec.files.iter().map(|f| Value::String(f.path.clone())).collect::<Vec<_>>(),
            }),
        );
    }
    manifest.as_object_mut().unwrap().insert("dependencies".into(), Value::Object(deps));
    save_json(&p.manifest, &manifest)?;
    save_json(&p.lock, &json!({"packages": lock_packages}))?;
    Ok(())
}

// ------------------------------------------------------------- writer lock

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriterLock {
    pub pid: i64,
    pub started_at: f64,
    pub token: String,
}

fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    !(err.raw_os_error() == Some(libc::ESRCH))
}

fn read_lock_file(path: &Path) -> (String, Value) {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let info = serde_json::from_str::<Value>(&raw).ok();
            let info = match info {
                Some(v) if v.is_object() => v,
                _ => json!({}),
            };
            (raw, info)
        }
        Err(_) => (String::new(), json!({})),
    }
}

fn lock_is_stale(path: &Path, info: &Value) -> bool {
    let started = info.get("started_at").and_then(|v| v.as_f64()).or_else(|| {
        fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
    });
    let started = match started {
        Some(s) => s,
        None => return true,
    };
    if now_secs() - started > LOCK_STALE_SECONDS {
        return true;
    }
    if let Some(pid) = info.get("pid").and_then(|v| v.as_i64()) {
        if pid > 0 && !pid_alive(pid) {
            return true;
        }
    }
    false
}

pub fn acquire_writer_lock() -> Result<WriterLock, String> {
    let p = paths();
    let lock_path = &p.writer_lock;
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
    }
    let token = hex_encode(&random_bytes(16));
    let info = WriterLock { pid: std::process::id() as i64, started_at: now_secs(), token };
    let payload = serde_json::to_string(&info).map_err(|e| e.to_string())? + "\n";
    for _ in 0..10 {
        match fs::OpenOptions::new().create_new(true).write(true).open(lock_path) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(payload.as_bytes()).map_err(|e| e.to_string())?;
                f.flush().map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
                if let Some(parent) = lock_path.parent() {
                    fsync_dir(parent);
                }
                return Ok(info);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let (raw, existing) = read_lock_file(lock_path);
                if fs::symlink_metadata(lock_path).is_err() {
                    continue;
                }
                if !lock_is_stale(lock_path, &existing) {
                    let who = match existing.get("pid").and_then(|v| v.as_i64()) {
                        Some(pid) => format!("PID {}", pid),
                        None => "an unknown process".to_string(),
                    };
                    return Err(format!(
                        "AirCake is busy: {} holds the writer lock {}. Wait for that process to finish. If no AirCake process is running, remove {} and try again.",
                        who,
                        lock_path.display(),
                        lock_path.display()
                    ));
                }
                let (raw_again, _) = read_lock_file(lock_path);
                if raw_again != raw {
                    continue;
                }
                let _ = fs::remove_file(lock_path);
                let old_pid = match existing.get("pid").and_then(|v| v.as_i64()) {
                    Some(pid) => format!("PID {}", pid),
                    None => "PID unknown".into(),
                };
                println!("[AirCake] Recovered stale writer lock ({}).", old_pid);
                continue;
            }
            Err(e) => return Err(format!("{}: {}", lock_path.display(), e)),
        }
    }
    Err(format!("Could not acquire writer lock {} after several attempts", lock_path.display()))
}

pub fn release_writer_lock(info: &WriterLock) {
    let p = paths();
    let lock_path = p.writer_lock;
    let (_, current) = read_lock_file(&lock_path);
    if current.get("token").and_then(|v| v.as_str()) == Some(info.token.as_str()) {
        let _ = fs::remove_file(&lock_path);
        if let Some(parent) = lock_path.parent() {
            fsync_dir(parent);
        }
    }
}
