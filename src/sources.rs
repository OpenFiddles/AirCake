use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::db::sync_compat_files;
use crate::forge::ForgeClient;
use crate::meta::normalize_meta;
use crate::minisign::{
    generate_minisign_keypair, load_minisign_secret_key, load_trusted_key_file, sign_index_bytes,
    PublicKey,
};
use crate::util::{
    load_json, now_secs, paths, read_config, read_config_at, root_prefix, save_json, CACHE_TTL,
    TRUST_WARNING, DEFAULT_INDEX,
};

pub fn load_sources() -> Vec<Value> {
    let data = load_json(&paths().sources, json!({"sources": []}));
    match data.get("sources").and_then(|v| v.as_array()) {
        Some(a) => a.clone(),
        None => vec![],
    }
}

pub fn save_sources(sources: &[Value]) -> Result<(), String> {
    save_json(&paths().sources, &json!({"sources": sources}))
}

pub fn split_key_pins(value: &str) -> Vec<String> {
    value.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

pub fn resolve_key_path(value: &str, base: Option<&Path>) -> PathBuf {
    let raw = value.trim().trim_matches('"').trim_matches('\'');
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        match std::env::var("HOME") {
            Ok(home) => format!("{}/{}", home.trim_end_matches('/'), rest),
            Err(_) => raw.to_string(),
        }
    } else {
        raw.to_string()
    };
    let mut p = PathBuf::from(&expanded);
    if !p.is_absolute() {
        let base = base
            .map(|b| b.to_path_buf())
            .unwrap_or_else(|| paths().config.parent().unwrap_or(Path::new("/")).to_path_buf());
        p = base.join(p);
    } else if root_prefix() != Path::new("/") {
        let rooted = root_prefix().join(expanded.trim_start_matches('/'));
        if rooted.exists() {
            p = rooted;
        }
    }
    p
}

pub fn default_trusted_key_paths() -> Vec<PathBuf> {
    let p = paths();
    let mut found: Vec<PathBuf> = Vec::new();
    for folder in [&p.trusted_keys, &p.aircake_dir] {
        if folder.is_dir() {
            let mut names: Vec<PathBuf> = match fs::read_dir(folder) {
                Ok(rd) => rd
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|x| x.extension().and_then(|e| e.to_str()) == Some("pub"))
                    .collect(),
                Err(_) => vec![],
            };
            names.sort();
            for path in names {
                if path.is_file() && !found.contains(&path) {
                    found.push(path);
                }
            }
        }
    }
    found
}

pub fn source_trusted_key_pin(source_name: &str, config: Option<&BTreeMap<String, String>>) -> (Option<String>, PathBuf) {
    let owned_config;
    let config = match config {
        Some(c) => c,
        None => {
            owned_config = read_config();
            &owned_config
        }
    };
    if source_name == "main" {
        let base = paths().config.parent().unwrap_or(Path::new("/")).to_path_buf();
        return (config.get("trusted_key").cloned(), base);
    }
    let base = paths().sources.parent().unwrap_or(Path::new("/")).to_path_buf();
    for source in load_sources() {
        if source.get("name").and_then(|v| v.as_str()) == Some(source_name) {
            return (
                source.get("trusted_key").and_then(|v| v.as_str()).map(|s| s.to_string()),
                base,
            );
        }
    }
    (None, base)
}

pub fn load_trusted_keys_for_source(
    source_name: &str,
    spec: &str,
    config: Option<&BTreeMap<String, String>>,
) -> Result<Vec<PublicKey>, String> {
    let fail = |reason: String| -> String {
        format!("source '{}' ({}): {}; refusing the index", source_name, spec, reason)
    };
    let (pin, base) = source_trusted_key_pin(source_name, config);
    let mut paths_to_load: Vec<PathBuf> = Vec::new();
    if let Some(pin) = pin {
        for value in split_key_pins(&pin) {
            let path = resolve_key_path(&value, Some(&base));
            if !path.is_file() {
                return Err(fail(format!("trusted_key file not found: {}", path.display())));
            }
            paths_to_load.push(path);
        }
    } else {
        paths_to_load = default_trusted_key_paths();
    }
    if paths_to_load.is_empty() {
        return Err(fail(format!(
            "no trusted keys configured (add a .pub key under {} or set trusted_key= in /etc/aircake.conf or the source)",
            paths().trusted_keys.display()
        )));
    }
    let mut keys = Vec::new();
    for path in paths_to_load {
        match load_trusted_key_file(&path) {
            Ok(k) => keys.push(k),
            Err(e) => return Err(fail(e)),
        }
    }
    Ok(keys)
}

pub fn index_specs(client: &ForgeClient) -> Vec<(String, String)> {
    let mut specs = vec![("main".to_string(), client.index_spec())];
    for s in load_sources() {
        if s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let spec = s.get("spec").and_then(|v| v.as_str()).unwrap_or("").to_string();
            specs.push((name, spec));
        }
    }
    specs
}

fn is_signature_error(e: &str) -> bool {
    e.starts_with("source '") && e.contains("refusing the index")
}

pub fn merged_index(client: &ForgeClient, refresh: bool) -> Result<BTreeMap<String, Value>, String> {
    let specs = index_specs(client);
    let spec_list: Value = Value::Array(
        specs
            .iter()
            .map(|(n, s)| json!([n, s]))
            .collect(),
    );
    let mut plan: Vec<(String, String, Vec<PublicKey>)> = Vec::new();
    for (name, spec) in &specs {
        let keys = load_trusted_keys_for_source(name, spec, None)?;
        plan.push((name.clone(), spec.clone(), keys));
    }
    let trust: Value = Value::Array(
        plan.iter()
            .map(|(name, spec, keys)| {
                let mut ids: Vec<String> = keys.iter().map(|k| k.key_id_hex.clone()).collect();
                ids.sort();
                json!([name, spec, ids])
            })
            .collect(),
    );
    let cache_path = paths().index_cache;
    let cached = load_json(&cache_path, Value::Null);
    let cache_matches = cached.is_object()
        && cached.get("specs") == Some(&spec_list)
        && cached.get("trust") == Some(&trust);
    if cache_matches && !refresh {
        let fetched_at = cached.get("fetched_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if now_secs() - fetched_at < CACHE_TTL {
            if let Some(pkgs) = cached.get("packages") {
                if let Ok(map) = serde_json::from_value::<BTreeMap<String, Value>>(pkgs.clone()) {
                    return Ok(map);
                }
            }
        }
    }
    match fetch_merged_index(client, &specs, &plan) {
        Ok(merged) => {
            let data = json!({
                "fetched_at": now_secs(),
                "specs": spec_list,
                "trust": trust,
                "packages": merged,
            });
            save_json(&cache_path, &data)?;
            Ok(merged)
        }
        Err(e) => {
            if is_signature_error(&e) {
                return Err(e);
            }
            if cache_matches {
                if let Some(pkgs) = cached.get("packages") {
                    if let Ok(map) = serde_json::from_value::<BTreeMap<String, Value>>(pkgs.clone()) {
                        eprintln!("[AirCake] WARNING: could not refresh the index; using the cached copy.");
                        return Ok(map);
                    }
                }
            }
            Err(e)
        }
    }
}

fn fetch_merged_index(
    client: &ForgeClient,
    specs: &[(String, String)],
    plan: &[(String, String, Vec<PublicKey>)],
) -> Result<BTreeMap<String, Value>, String> {
    let mut merged: BTreeMap<String, Value> = BTreeMap::new();
    for ((source_name, spec), (_, _, keys)) in specs.iter().zip(plan.iter()) {
        let entries = client.read_index_spec(spec, source_name, Some(keys))?;
        for (name, entry_val) in entries {
            if merged.contains_key(&name) {
                continue;
            }
            let mut entry = if entry_val.is_object() {
                entry_val.clone()
            } else {
                json!({"name": name, "source": entry_val})
            };
            let existing_name = entry.get("name").cloned().unwrap_or(Value::Null);
            let use_name = match &existing_name {
                Value::String(s) if !s.is_empty() => existing_name.clone(),
                _ => Value::String(name.clone()),
            };
            entry.as_object_mut().unwrap().insert("name".into(), use_name);
            let mut normalized = normalize_meta(&entry, &format!("index entry {}", name))?;
            let obj = normalized.as_object_mut().unwrap();
            obj.insert("_source".into(), Value::String(spec.clone()));
            obj.insert("_source_name".into(), Value::String(source_name.clone()));
            let real_name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            merged.insert(real_name, normalized);
        }
    }
    Ok(merged)
}

pub fn change_main_mirror(spec: &str) -> Result<(), String> {
    if !(spec.starts_with("https://")
        || spec.starts_with("http://")
        || (spec.contains(':') && spec.contains('/')))
    {
        return Err(format!("Not an index URL or repository spec: {}", spec));
    }
    let config_path = paths().config;
    let text = fs::read_to_string(&config_path).unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    let mut done = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let is_index_line = trimmed
            .strip_prefix("index")
            .map(|rest| rest.trim_start().starts_with('='))
            .unwrap_or(false);
        if is_index_line {
            if !done {
                out.push(format!("index = {}", spec));
                done = true;
            }
            continue;
        }
        out.push(line.to_string());
    }
    if !done {
        out.push(format!("index = {}", spec));
    }
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
    }
    fs::write(&config_path, out.join("\n") + "\n").map_err(|e| e.to_string())?;
    println!("[AirCake] Main mirror is now {}", spec);
    if std::env::var("AIRCAKE_INDEX").map(|v| !v.is_empty()).unwrap_or(false) {
        println!("[AirCake] Note: AIRCAKE_INDEX is set and overrides the config file.");
    }
    Ok(())
}

pub fn source_name_for(spec: &str) -> String {
    let lower = spec.to_lowercase();
    let mut slug = String::new();
    let mut prev_sep = false;
    for c in lower.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
            prev_sep = false;
        } else if !prev_sep && !slug.is_empty() {
            slug.push('-');
            prev_sep = true;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    let tail: String = if slug.len() > 40 {
        slug[slug.len() - 40..].to_string()
    } else {
        slug
    };
    let tail = tail.trim_matches('-').to_string();
    if tail.is_empty() { "source".into() } else { tail }
}

pub fn cmd_keys() -> Result<(), String> {
    println!("Trusted index signing keys:");
    let default_paths = default_trusted_key_paths();
    if default_paths.is_empty() {
        println!("  (no default keys in {})", paths().trusted_keys.display());
    }
    for path in &default_paths {
        match load_trusted_key_file(path) {
            Ok(key) => println!("  {}  {}  (default)", key.key_id_hex, path.display()),
            Err(e) => println!("  INVALID  {}: {}", path.display(), e),
        }
    }
    let config = read_config();
    if let Some(main_pin) = config.get("trusted_key") {
        if !main_pin.is_empty() {
            let spec = std::env::var("AIRCAKE_INDEX")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| config.get("index").cloned().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| DEFAULT_INDEX.to_string());
            println!("  main mirror ({}):", spec);
            let base = paths().config.parent().unwrap_or(Path::new("/")).to_path_buf();
            for value in split_key_pins(main_pin) {
                let path = resolve_key_path(&value, Some(&base));
                match load_trusted_key_file(&path) {
                    Ok(key) => println!("  {}  {}  (main trusted_key=)", key.key_id_hex, path.display()),
                    Err(e) => println!("  INVALID  {}: {}", path.display(), e),
                }
            }
        }
    } else {
        println!("  main mirror: uses the default keys");
    }
    for s in load_sources() {
        let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let enabled = s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let state = if enabled { "enabled" } else { "disabled" };
        let pin = s.get("trusted_key").and_then(|v| v.as_str()).unwrap_or("");
        if pin.is_empty() {
            println!("  source {} ({}): uses the default keys", name, state);
            continue;
        }
        let base = paths().sources.parent().unwrap_or(Path::new("/")).to_path_buf();
        for value in split_key_pins(pin) {
            let path = resolve_key_path(&value, Some(&base));
            match load_trusted_key_file(&path) {
                Ok(key) => println!("  {}  {}  (source {}, {})", key.key_id_hex, path.display(), name, state),
                Err(e) => println!("  INVALID  {}: {}", path.display(), e),
            }
        }
    }
    Ok(())
}

pub fn cmd_keygen(
    secret: &str,
    public: &str,
    force: bool,
) -> Result<(), String> {
    let secret_path = PathBuf::from(secret);
    let public_path = PathBuf::from(public);
    if !force && (secret_path.exists() || public_path.exists()) {
        return Err("refusing to overwrite an existing key file (use --force)".into());
    }
    let (secret_text, public_text, key_id_hex) = generate_minisign_keypair();
    if let Some(parent) = secret_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Some(parent) = public_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&secret_path, secret_text).map_err(|e| e.to_string())?;
    crate::util::chmod(&secret_path, 0o600)?;
    fs::write(&public_path, public_text).map_err(|e| e.to_string())?;
    crate::util::chmod(&public_path, 0o644)?;
    println!("[AirCake] Wrote minisign secret key {} (mode 0600)", secret_path.display());
    println!("[AirCake] Wrote minisign public key {} (key {})", public_path.display(), key_id_hex);
    println!("[AirCake] Put the public key under /etc/aircake/trusted-keys/ or pin it with trusted_key=; never commit the secret key.");
    Ok(())
}

pub struct SourceArgs {
    pub action: String,
    pub spec: Option<String>,
    pub name: Option<String>,
    pub enable: bool,
    pub trusted_key: Option<String>,
}

pub fn cmd_source(args: &SourceArgs) -> Result<(), String> {
    let mut sources = load_sources();
    if args.action == "list" {
        if sources.is_empty() {
            println!("No extra sources. The main mirror is the only source.");
        }
        for s in &sources {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let spec = s.get("spec").and_then(|v| v.as_str()).unwrap_or("");
            println!("{:<24} {:<9} {}", name, if enabled { "enabled" } else { "disabled" }, spec);
        }
        return Ok(());
    }
    if args.action == "add" {
        let spec = args.spec.clone().ok_or_else(|| "source add needs a URL or repository spec".to_string())?;
        let name = args
            .name
            .clone()
            .unwrap_or_else(|| source_name_for(&spec))
            .to_lowercase();
        if sources.iter().any(|s| s.get("name").and_then(|v| v.as_str()) == Some(name.as_str())) {
            return Err(format!("A source named {} already exists", name));
        }
        if sources.iter().any(|s| s.get("spec").and_then(|v| v.as_str()) == Some(spec.as_str())) {
            return Err("That source is already added".into());
        }
        let mut entry = json!({"name": name, "spec": spec, "enabled": args.enable});
        if let Some(tk) = &args.trusted_key {
            if !tk.is_empty() {
                let pin_path = resolve_key_path(tk, Some(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))));
                if !pin_path.is_file() {
                    return Err(format!("trusted key file not found: {}", pin_path.display()));
                }
                load_trusted_key_file(&pin_path)?;
                let resolved = fs::canonicalize(&pin_path).unwrap_or(pin_path);
                entry.as_object_mut().unwrap().insert(
                    "trusted_key".into(),
                    Value::String(resolved.to_string_lossy().to_string()),
                );
            }
        }
        sources.push(entry.clone());
        save_sources(&sources)?;
        println!(
            "[AirCake] Added source {} ({})",
            name,
            if args.enable { "enabled" } else { "disabled by default" }
        );
        if let Some(tk) = entry.get("trusted_key").and_then(|v| v.as_str()) {
            println!("[AirCake] Pinned trusted key: {}", tk);
        }
        if args.enable {
            println!("{}", TRUST_WARNING);
        }
        return Ok(());
    }
    let name = match &args.spec {
        Some(s) if !s.is_empty() => s.clone(),
        _ => return Err(format!("source {} needs a source name", args.action)),
    };
    let pos = sources
        .iter()
        .position(|s| s.get("name").and_then(|v| v.as_str()) == Some(name.to_lowercase().as_str()));
    let idx = match pos {
        Some(i) => i,
        None => return Err(format!("No extra source named {}", name)),
    };
    match args.action.as_str() {
        "remove" => {
            sources.remove(idx);
            save_sources(&sources)?;
            println!("[AirCake] Removed source {}", name);
        }
        "enable" | "disable" => {
            let enabled = args.action == "enable";
            sources[idx].as_object_mut().unwrap().insert("enabled".into(), Value::Bool(enabled));
            save_sources(&sources)?;
            println!("[AirCake] Source {} {}d", name, args.action);
            if enabled {
                println!("{}", TRUST_WARNING);
            }
        }
        other => return Err(format!("Unknown source action {}", other)),
    }
    Ok(())
}

// ------------------------------------------------------------ index builder

pub fn build_index(root: &Path) -> Result<Value, String> {
    let spec = std::env::var("AIRCAKE_INDEX")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| read_config().get("index").cloned().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| DEFAULT_INDEX.to_string());
    let base = spec.split('@').next().unwrap_or(&spec).to_string();
    let mut packages = serde_json::Map::new();
    let folder_root = root.join("packages");
    let mut folders: Vec<PathBuf> = if folder_root.is_dir() {
        fs::read_dir(&folder_root)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect()
    } else {
        vec![]
    };
    folders.sort();
    for folder in folders {
        if !folder.is_dir() {
            continue;
        }
        let folder_name = folder.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let raw = load_json(&folder.join("package.json"), Value::Null);
        let has_name = raw.get("name").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
        if !raw.is_object() || !has_name {
            eprintln!("[AirCake] skip {}: no package.json with a name", folder_name);
            continue;
        }
        let meta = normalize_meta(&raw, &format!("{}/package.json", folder_name))?;
        let mut entry = serde_json::Map::new();
        for key in [
            "format", "name", "version", "release", "arch", "license", "maintainer", "homepage",
            "description", "icon", "requires", "conflicts", "provides", "kind", "scope", "hardware",
        ] {
            if let Some(v) = meta.get(key) {
                entry.insert(key.into(), v.clone());
            }
        }
        entry.insert("format".into(), json!(2));
        if meta.get("url").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
            entry.insert("url".into(), meta.get("url").cloned().unwrap());
            entry.insert("sha256".into(), meta.get("sha256").cloned().unwrap());
            if let Some(size) = meta.get("size").filter(|v| v.as_i64().unwrap_or(0) != 0) {
                entry.insert("size".into(), size.clone());
            }
        } else {
            entry.insert("source".into(), json!(format!("{}/{}@main", base, folder_name)));
            entry.insert("path".into(), json!(format!("packages/{}", folder_name)));
            entry.insert("sha256".into(), json!(crate::meta::tree_hash_dir(&folder)));
        }
        let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        packages.insert(name, Value::Object(entry));
    }
    Ok(json!({
        "format": 2,
        "generated_by": "aircake index",
        "packages": Value::Object(packages),
    }))
}

pub fn cmd_index(
    root: &Path,
    sign: bool,
    key: Option<&str>,
    trusted_comment: Option<&str>,
) -> Result<(), String> {
    if !root.join("packages").is_dir() {
        return Err(format!("{} has no packages/ directory.", root.display()));
    }
    let index = build_index(root)?;
    save_json(&root.join("index.json"), &index)?;
    let names: Vec<String> = index
        .get("packages")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    println!(
        "Wrote {} with {} package(s): {}",
        root.join("index.json").display(),
        names.len(),
        if names.is_empty() { "none".to_string() } else { names.join(", ") }
    );
    if sign {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let key_path = if let Some(k) = key {
            resolve_key_path(k, Some(&cwd))
        } else if let Ok(env_key) = std::env::var("AIRCAKE_SIGNING_KEY") {
            if env_key.is_empty() {
                return Err("index --sign needs --key <secret.key>, AIRCAKE_SIGNING_KEY or signing_key= in /etc/aircake.conf".into());
            }
            resolve_key_path(&env_key, Some(&cwd))
        } else if let Some(cfg_key) = read_config().get("signing_key").cloned().filter(|s| !s.is_empty()) {
            let base = paths().config.parent().unwrap_or(Path::new("/")).to_path_buf();
            resolve_key_path(&cfg_key, Some(&base))
        } else {
            let home = std::env::var("HOME").unwrap_or_default();
            let p = PathBuf::from(home).join(".minisign/minisign.key");
            if p.is_file() {
                p
            } else {
                return Err("index --sign needs --key <secret.key>, AIRCAKE_SIGNING_KEY or signing_key= in /etc/aircake.conf".into());
            }
        };
        let secret = load_minisign_secret_key(&key_path)?;
        let data = fs::read(root.join("index.json")).map_err(|e| e.to_string())?;
        let signature = sign_index_bytes(&data, &secret, "index.json", trusted_comment, "signature from aircake")?;
        let sig_path = root.join("index.json.minisig");
        fs::write(&sig_path, signature).map_err(|e| e.to_string())?;
        println!(
            "[AirCake] Signed {} with key {} -> {}",
            root.join("index.json").display(),
            secret.key_id_hex,
            sig_path.display()
        );
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: fn(&Path), _: fn(&BTreeMap<String, crate::db::PackageRecord>)) {
    let _ = sync_compat_files;
    let _ = read_config_at;
    let _ = load_minisign_secret_key;
}
