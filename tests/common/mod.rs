#![allow(dead_code)]

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use blake2::digest::consts::U64;
use blake2::{Blake2b, Digest};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};
use sha2::Sha256;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempRoot {
    pub path: PathBuf,
}

impl TempRoot {
    pub fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("aircake-rs-test-{}-{}-{}", std::process::id(), n, t));
        fs::create_dir_all(&path).unwrap();
        TempRoot { path }
    }
    pub fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn run_in(root: &Path, args: &[&str]) -> (i32, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aircake"))
        .args(args)
        .env("AIRCAKE_ROOT", root)
        .env_remove("AIRCAKE_INDEX")
        .env_remove("AIRCAKE_CONF")
        .env_remove("AIRCAKE_BITBUCKET_TOKEN")
        .env_remove("AIRCAKE_BITBUCKET_USER")
        .env_remove("AIRCAKE_TOKEN")
        .env_remove("AIRCAKE_SIGNING_KEY")
        .output()
        .expect("run aircake");
    let code = output.status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    (code, combined)
}

pub struct Server {
    pub url: String,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl Server {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let files_clone = files.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .split('?')
                    .next()
                    .unwrap_or("/")
                    .to_string();
                let body = files_clone.lock().unwrap().get(&path).cloned();
                let resp = match body {
                    Some(b) => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&b);
                        r
                    }
                    None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot found".to_vec(),
                };
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        Server { url: format!("http://{}", addr), files }
    }

    pub fn set(&self, path: &str, data: impl Into<Vec<u8>>) {
        self.files.lock().unwrap().insert(path.to_string(), data.into());
    }

    pub fn remove(&self, path: &str) {
        self.files.lock().unwrap().remove(path);
    }
}

// ------------------------------------------------------------- zip writer

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

pub fn owner_extra(uid: u32, gid: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(1);
    let u = uid.to_le_bytes();
    data.push(4);
    data.extend_from_slice(&u);
    let g = gid.to_le_bytes();
    data.push(4);
    data.extend_from_slice(&g);
    let mut out = Vec::new();
    out.extend_from_slice(&0x7875u16.to_le_bytes());
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&data);
    out
}

pub struct ZipBuilder {
    entries: Vec<(String, Vec<u8>, u32, Vec<u8>)>,
}

impl ZipBuilder {
    pub fn new() -> Self {
        ZipBuilder { entries: Vec::new() }
    }
    pub fn add(&mut self, name: &str, data: &[u8], mode: u32) -> &mut Self {
        self.entries.push((name.to_string(), data.to_vec(), mode, Vec::new()));
        self
    }
    pub fn add_owner(&mut self, name: &str, data: &[u8], mode: u32, uid: u32, gid: u32) -> &mut Self {
        self.entries
            .push((name.to_string(), data.to_vec(), mode, owner_extra(uid, gid)));
        self
    }
    pub fn add_symlink(&mut self, name: &str, target: &str) -> &mut Self {
        self.entries.push((
            name.to_string(),
            target.as_bytes().to_vec(),
            0o120777,
            Vec::new(),
        ));
        self
    }
    pub fn build(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for (name, data, mode, extra) in &self.entries {
            let offset = out.len() as u32;
            let name_b = name.as_bytes();
            let crc = crc32(data);
            let size = data.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(extra);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&(mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_b);
            central.extend_from_slice(extra);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

// --------------------------------------------------------------- packages

#[derive(Clone)]
pub struct PItem {
    pub rel: String,
    pub data: Vec<u8>,
    pub mode: u32,
    pub symlink: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

pub fn pfile(rel: &str, data: impl Into<Vec<u8>>) -> PItem {
    let data = data.into();
    let mode = if rel.starts_with("bin/") || rel.contains("/bin/") || rel.contains("/sbin/") {
        0o755
    } else {
        0o644
    };
    PItem { rel: rel.to_string(), data, mode, symlink: false, uid: None, gid: None }
}

pub fn pfile_mode(rel: &str, data: impl Into<Vec<u8>>, mode: u32) -> PItem {
    PItem { rel: rel.to_string(), data: data.into(), mode, symlink: false, uid: None, gid: None }
}

pub fn plink(rel: &str, target: &str) -> PItem {
    PItem {
        rel: rel.to_string(),
        data: target.as_bytes().to_vec(),
        mode: 0o777,
        symlink: true,
        uid: None,
        gid: None,
    }
}

impl PItem {
    pub fn owner(mut self, uid: u32, gid: u32) -> Self {
        self.uid = Some(uid);
        self.gid = Some(gid);
        self
    }
    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }
}

pub fn tree_hash(items: &[PItem]) -> String {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for it in items {
        if !it.symlink {
            files.insert(it.rel.clone(), it.data.clone());
        }
    }
    let mut h = Sha256::new();
    for (rel, data) in files {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update(&data);
    }
    let d = h.finalize();
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn base_meta(name: &str, version: &str) -> Value {
    json!({
        "format": 2, "name": name, "version": version, "release": 1,
        "arch": ["any"], "license": "MIT", "maintainer": "OpenFiddles",
        "homepage": "https://github.com/OpenFiddles",
        "description": format!("{} test package", name),
        "icon": "", "requires": {}, "conflicts": [], "provides": []
    })
}

pub fn merge_meta(name: &str, version: &str, extra: &Value) -> Value {
    let mut m = base_meta(name, version);
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            m.as_object_mut().unwrap().insert(k.clone(), v.clone());
        }
    }
    m
}

pub fn airp(items: &[PItem], meta: &Value, add_sha: bool) -> (Value, Vec<u8>) {
    let mut meta = meta.clone();
    if add_sha {
        meta.as_object_mut()
            .unwrap()
            .insert("sha256".into(), Value::String(tree_hash(items)));
    }
    let mut zb = ZipBuilder::new();
    zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
    for it in items {
        let name = format!("files/{}", it.rel);
        if it.symlink {
            let target = String::from_utf8_lossy(&it.data).to_string();
            zb.add_symlink(&name, &target);
        } else if let (Some(uid), Some(gid)) = (it.uid, it.gid) {
            zb.add_owner(&name, &it.data, it.mode, uid, gid);
        } else {
            zb.add(&name, &it.data, it.mode);
        }
    }
    (meta, zb.build())
}

pub fn write_airp(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

// -------------------------------------------------------------- minisign

pub fn sign_index_bytes_with_key(data: &[u8], secret_path: &Path) -> String {
    let text = fs::read_to_string(secret_path).unwrap();
    let lines: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    let encoded = if lines[0].starts_with("untrusted comment:") && lines.len() > 1 { lines[1] } else { lines[0] };
    let raw = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
    assert_eq!(raw.len(), 158);
    let key_id = &raw[54..62];
    let seed: [u8; 32] = raw[62..94].try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed);
    let mut h = Blake2b::<U64>::new();
    h.update(data);
    let digest = h.finalize();
    let sig = signing.sign(&digest).to_bytes();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"ED");
    payload.extend_from_slice(key_id);
    payload.extend_from_slice(&sig);
    let comment = "timestamp:0\tfile:index.json\thashed";
    let mut gmsg = sig.to_vec();
    gmsg.extend_from_slice(comment.as_bytes());
    let gsig = signing.sign(&gmsg).to_bytes();
    format!(
        "untrusted comment: signature from test\n{}\ntrusted comment: {}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(&payload),
        comment,
        base64::engine::general_purpose::STANDARD.encode(&gsig)
    )
}

pub fn publish_index(
    root: &Path,
    server: &Server,
    key_path: &Path,
    route: &str,
    entries: &BTreeMap<String, Value>,
) {
    let data = json!({"format": 2, "packages": entries});
    let mut bytes = serde_json::to_string_pretty(&data).unwrap().into_bytes();
    bytes.push(b'\n');
    server.set(route, bytes.clone());
    let sig = sign_index_bytes_with_key(&bytes, key_path);
    server.set(&format!("{}.minisig", route), sig.into_bytes());
}

pub struct KeySet {
    pub secret: PathBuf,
    pub public: PathBuf,
    pub key_id: String,
    pub trusted: PathBuf,
}

pub fn setup_keys(root: &Path, server: &Server) -> KeySet {
    let dir = root.join("keys");
    let secret = dir.join("throwaway.key");
    let public = dir.join("throwaway.pub");
    let (code, out) = run_in(root, &["keygen", "--secret", secret.to_str().unwrap(), "--public", public.to_str().unwrap()]);
    assert_eq!(code, 0, "keygen failed: {}", out);
    let trusted_dir = root.join("etc/aircake/trusted-keys");
    fs::create_dir_all(&trusted_dir).unwrap();
    let trusted = trusted_dir.join("throwaway.pub");
    fs::copy(&public, &trusted).unwrap();
    let spec = format!("{}/index.json", server.url);
    let (code, out) = run_in(root, &["change", &spec]);
    assert_eq!(code, 0, "change failed: {}", out);
    // Derive key id from public key file.
    let pub_text = fs::read_to_string(&trusted).unwrap_or_default();
    let key_id = pub_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .nth(1)
        .and_then(|l| base64::engine::general_purpose::STANDARD.decode(l.trim()).ok())
        .map(|raw| {
            let mut v = [0u8; 8];
            v.copy_from_slice(&raw[2..10]);
            format!("{:016X}", u64::from_le_bytes(v))
        })
        .unwrap_or_default();
    KeySet { secret, public, key_id, trusted }
}

/// Build package folders with url stubs, run `aircake index --sign`, publish to server.
pub fn publish_packages(
    root: &Path,
    server: &Server,
    key: &KeySet,
    repo: &str,
    route: &str,
    packages: &[(Value, Vec<u8>)],
) -> Value {
    let repo_dir = root.join(repo);
    let _ = fs::remove_dir_all(&repo_dir);
    fs::create_dir_all(repo_dir.join("packages")).unwrap();
    for (meta, airp_bytes) in packages {
        let name = meta.get("name").and_then(|v| v.as_str()).unwrap().to_string();
        let version = meta.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0").to_string();
        let url_path = format!("/pkgs/{}-{}.airp", name, version);
        let url = format!("{}{}", server.url, url_path);
        server.set(&url_path, airp_bytes.clone());
        let mut stub = meta.as_object().cloned().unwrap_or_default();
        stub.remove("sha256");
        stub.insert("url".into(), Value::String(url));
        stub.insert("sha256".into(), Value::String(sha256_hex(airp_bytes)));
        stub.insert("size".into(), json!(airp_bytes.len()));
        let folder = repo_dir.join("packages").join(&name);
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            folder.join("package.json"),
            serde_json::to_string_pretty(&Value::Object(stub)).unwrap() + "\n",
        )
        .unwrap();
    }
    let repo_s = repo_dir.to_string_lossy().to_string();
    let key_s = key.secret.to_string_lossy().to_string();
    let (code, out) = run_in(
        root,
        &["index", "--root", &repo_s, "--sign", "--key", &key_s],
    );
    assert_eq!(code, 0, "index build failed: {}", out);
    let index_bytes = fs::read(repo_dir.join("index.json")).unwrap();
    let sig_bytes = fs::read(repo_dir.join("index.json.minisig")).unwrap();
    server.set(route, index_bytes.clone());
    server.set(&format!("{}.minisig", route), sig_bytes);
    serde_json::from_slice(&index_bytes).unwrap()
}

pub fn update(root: &Path) -> (i32, String) {
    run_in(root, &["update"])
}

pub fn tree_hash_dir_test(folder: &Path) -> String {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = match fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
            Err(_) => return,
        };
        entries.sort();
        for p in entries {
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(folder, folder, &mut files);
    let mut h = Sha256::new();
    for (rel, data) in files {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update(&data);
    }
    let d = h.finalize();
    d.iter().map(|b| format!("{:02x}", b)).collect()
}
