use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::util::{close_matches, machine};

pub fn version_key(version: &str) -> Vec<(u8, u64, String)> {
    let mut parts: Vec<(u8, u64, String)> = Vec::new();
    let chars: Vec<char> = version.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let s: String = chars[start..i].iter().collect();
            let n = s.parse::<u64>().unwrap_or(u64::MAX);
            parts.push((0, n, String::new()));
        } else if c.is_ascii_alphabetic() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_alphabetic() {
                i += 1;
            }
            let s: String = chars[start..i].iter().collect();
            parts.push((1, 0, s.to_lowercase()));
        } else {
            i += 1;
        }
    }
    parts
}

pub fn compare_versions(a: &str, b: &str) -> i32 {
    let mut ka = version_key(a);
    let mut kb = version_key(b);
    let pad = (0u8, 0u64, String::new());
    while ka.len() < kb.len() {
        ka.push(pad.clone());
    }
    while kb.len() < ka.len() {
        kb.push(pad.clone());
    }
    if ka > kb {
        1
    } else if ka < kb {
        -1
    } else {
        0
    }
}

pub fn satisfies(version: &str, spec: &str) -> Result<bool, String> {
    for clause in spec.to_string().split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        // ^(>=|<=|==|!=|>|<|=)?\s*(\S+)$
        let ops = [">=", "<=", "==", "!=", ">", "<", "="];
        let mut op = "==";
        let mut rest = clause;
        for candidate in ops {
            if let Some(r) = clause.strip_prefix(candidate) {
                op = candidate;
                rest = r.trim_start();
                break;
            }
        }
        if rest.is_empty() || rest.chars().any(|c| c.is_whitespace()) {
            return Err(format!("Bad version range: '{}'", spec));
        }
        let cmp = compare_versions(version, rest);
        let ok = match op {
            ">=" => cmp >= 0,
            "<=" => cmp <= 0,
            ">" => cmp > 0,
            "<" => cmp < 0,
            "==" | "=" => cmp == 0,
            "!=" => cmp != 0,
            _ => false,
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-'))
}

fn valid_version(v: &str) -> bool {
    let mut chars = v.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_digit() || c.is_ascii_alphabetic() || matches!(c, '.' | '+' | '-'))
}

fn as_int(v: Option<&Value>, default: i64) -> i64 {
    match v {
        None | Some(Value::Null) => default,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(default),
        Some(Value::Bool(true)) => 1,
        Some(Value::Bool(false)) => 0,
        _ => default,
    }
}

fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn normalize_meta(raw: &Value, where_: &str) -> Result<Value, String> {
    let obj = match raw.as_object() {
        Some(o) => o.clone(),
        None => return Err(format!("{}: metadata is not an object", where_)),
    };
    let mut meta = obj;
    let raw_name = meta.get("name").cloned().unwrap_or(Value::Null);
    let name = match &raw_name {
        Value::String(s) => s.trim().to_lowercase(),
        Value::Null => String::new(),
        other => other.to_string().trim().to_lowercase(),
    };
    if !valid_name(&name) {
        return Err(format!("{}: bad or missing package name {}", where_, json_repr(&raw_name)));
    }
    meta.insert("name".into(), Value::String(name));

    let raw_version = meta.get("version").cloned().unwrap_or(Value::Null);
    let version = if raw_version.is_null() || raw_version == json!("") {
        "0.0.0".to_string()
    } else {
        match &raw_version {
            Value::String(s) => s.trim().to_string(),
            other => other.to_string().trim().to_string(),
        }
    };
    if !valid_version(&version) {
        return Err(format!("{}: bad version '{}'", where_, version));
    }
    meta.insert("version".into(), Value::String(version));

    let format = {
        let v = meta.get("format").cloned().unwrap_or(Value::Null);
        if is_truthy(&v) { as_int(Some(&v), 1) } else { 1 }
    };
    meta.insert("format".into(), json!(format));
    let release = {
        let v = meta.get("release").cloned().unwrap_or(Value::Null);
        if is_truthy(&v) { as_int(Some(&v), 1) } else { 1 }
    };
    meta.insert("release".into(), json!(release));

    let arch_val = meta.get("arch").cloned().unwrap_or(Value::Null);
    let arch: Vec<String> = match arch_val {
        Value::Array(items) if !items.is_empty() => items.iter().map(|v| crate::util::value_as_string(v)).collect(),
        Value::Array(_) | Value::Null => vec!["any".into()],
        Value::String(s) => vec![s],
        other => vec![other.to_string()],
    };
    meta.insert("arch".into(), json!(arch));

    for key in ["license", "maintainer", "homepage", "description", "icon"] {
        let v = meta.get(key).cloned().unwrap_or(Value::Null);
        let s = if v.is_null() { String::new() } else { crate::util::value_as_string(&v) };
        meta.insert(key.into(), Value::String(s));
    }

    let requires_val = meta.get("requires").cloned().unwrap_or(Value::Null);
    let mut requires = Map::new();
    match requires_val {
        Value::Array(items) => {
            for r in items {
                requires.insert(crate::util::value_as_string(&r).to_lowercase(), json!(""));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let vs = if v.is_null() { String::new() } else { crate::util::value_as_string(&v) };
                requires.insert(k.to_lowercase(), Value::String(vs));
            }
        }
        Value::Null => {}
        _ => return Err(format!("{}: requires must be an object or a list", where_)),
    }
    meta.insert("requires".into(), Value::Object(requires));

    let kind = match meta.get("kind") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => "app".into(),
    };
    if !matches!(kind.as_str(), "app" | "driver" | "desktop" | "runtime") {
        return Err(format!("{}: unknown package kind '{}'", where_, kind));
    }
    meta.insert("kind".into(), Value::String(kind));

    let scope = match meta.get("scope") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_lowercase(),
        _ => "local".into(),
    };
    if !matches!(scope.as_str(), "local" | "system") {
        let raw_scope = meta.get("scope").cloned().unwrap_or(Value::Null);
        return Err(format!("{}: unknown package scope {}", where_, json_repr(&raw_scope)));
    }
    meta.insert("scope".into(), Value::String(scope));

    let hw = meta.get("hardware").cloned().unwrap_or(Value::Null);
    if !hw.is_object() && !hw.is_null() {
        return Err(format!("{}: hardware must be an object", where_));
    }
    meta.insert("hardware".into(), if hw.is_null() { Value::Object(Map::new()) } else { hw });

    for key in ["conflicts", "provides"] {
        let val = meta.get(key).cloned().unwrap_or(Value::Null);
        let list: Vec<String> = match val {
            Value::Null => vec![],
            Value::Array(items) => items.iter().map(|v| crate::util::value_as_string(v).to_lowercase()).collect(),
            Value::String(s) => {
                if s.is_empty() { vec![] } else { vec![s.to_lowercase()] }
            }
            other => vec![crate::util::value_as_string(&other).to_lowercase()],
        };
        meta.insert(key.into(), json!(list));
    }

    let url = match meta.get("url") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => String::new(),
    };
    if !url.is_empty() {
        let parsed = parse_url(&url)?;
        let local = matches!(parsed.host.as_str(), "localhost" | "127.0.0.1" | "::1");
        if parsed.scheme != "https" && !(parsed.scheme == "http" && local) {
            return Err(format!("{}: package url must be https:// (got '{}')", where_, url));
        }
        let before_q = url.split('?').next().unwrap_or(&url);
        if !(before_q.ends_with(".airp") || before_q.ends_with(".aird")) {
            return Err(format!("{}: package url must point at a .airp/.aird file (got '{}')", where_, url));
        }
        let digest = match meta.get("sha256") {
            Some(Value::String(s)) => s.to_lowercase(),
            Some(Value::Null) | None => String::new(),
            Some(other) => crate::util::value_as_string(other).to_lowercase(),
        };
        if !is_sha256_hex(&digest) {
            return Err(format!("{}: url package needs a sha256 file hash in the index", where_));
        }
        meta.insert("url".into(), Value::String(url));
        meta.insert("sha256".into(), Value::String(digest));
        if let Some(size_val) = meta.get("size").cloned() {
            if !size_val.is_null() {
                let size = as_int(Some(&size_val), 0);
                if size <= 0 {
                    return Err(format!("{}: bad package size {}", where_, size));
                }
                meta.insert("size".into(), json!(size));
            }
        }
    }
    Ok(Value::Object(meta))
}

pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_lowercase(), r),
        None => return Err(format!("not a URL: {}", url)),
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if hostport.starts_with('[') {
        hostport.split(']').next().unwrap_or("").trim_start_matches('[').to_string()
    } else {
        hostport.split(':').next().unwrap_or(hostport).to_lowercase()
    };
    Ok(ParsedUrl { scheme, host })
}

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
}

fn json_repr(v: &Value) -> String {
    match v {
        Value::String(s) => format!("'{}'", s),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn check_arch(meta: &Value) -> Result<(), String> {
    let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let version = meta.get("version").and_then(|v| v.as_str()).unwrap_or("");
    let arch: Vec<String> = meta
        .get("arch")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_else(|| vec!["any".into()]);
    let mach = machine();
    if !arch.iter().any(|a| a == "any") && !arch.iter().any(|a| a == &mach) {
        return Err(format!(
            "{} {} is for {}, this machine is {}",
            name,
            version,
            arch.join(", "),
            mach
        ));
    }
    Ok(())
}

pub fn tree_hash_files(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Sha256::new();
    for (rel, bytes) in files {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update(bytes);
    }
    crate::util::hex_encode(&h.finalize())
}

pub fn tree_hash_dir(folder: &Path) -> String {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if folder.is_dir() {
        collect_files(folder, folder, &mut files);
    }
    tree_hash_files(&files)
}

fn collect_files(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return,
    };
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files(base, &p, out);
        } else if meta.is_file() {
            if let (Ok(rel), Ok(bytes)) = (p.strip_prefix(base), std::fs::read(&p)) {
                out.insert(rel.to_string_lossy().replace('\\', "/"), bytes);
            }
        }
    }
}

pub fn not_found(name: &str, index: &BTreeMap<String, Value>) -> String {
    let keys: Vec<String> = index.keys().cloned().collect();
    let close = close_matches(name, &keys, 3, 0.6);
    let hint = if close.is_empty() {
        String::new()
    } else {
        format!(" Did you mean: {}?", close.join(", "))
    };
    format!("Package '{}' not found in any enabled source.{}", name, hint)
}

pub fn provides_entries(meta: &Value) -> Vec<String> {
    meta.get("provides")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default()
}

/// Split a provides string into (name, optional version).
pub fn split_provide(s: &str) -> (String, Option<String>) {
    match s.split_once('=') {
        Some((n, v)) => (n.to_string(), Some(v.to_string())),
        None => (s.to_string(), None),
    }
}

#[derive(Clone, Debug, Default)]
struct Selected {
    entry: Value,
}

pub struct Resolver<'a> {
    index: &'a BTreeMap<String, Value>,
    installed: &'a BTreeMap<String, crate::db::PackageRecord>,
}

pub fn resolve(
    names: &[String],
    index: &BTreeMap<String, Value>,
    installed: &BTreeMap<String, crate::db::PackageRecord>,
) -> Result<Vec<Value>, String> {
    let mut providers: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    for (entry_name, entry) in index {
        for virtual_raw in provides_entries(entry) {
            let (vname, vver) = split_provide(&virtual_raw);
            let ver = vver.or_else(|| entry.get("version").and_then(|v| v.as_str()).map(|s| s.to_string()));
            providers.entry(vname).or_default().push((entry_name.clone(), ver));
        }
    }
    let r = Resolver { index, installed };
    let mut plan = Vec::new();
    let mut selected: BTreeMap<String, Value> = BTreeMap::new();
    let mut visiting: Vec<String> = Vec::new();

    fn entry_for<'a>(
        name: &str,
        index: &'a BTreeMap<String, Value>,
        providers: &BTreeMap<String, Vec<(String, Option<String>)>>,
        spec: &str,
    ) -> Result<&'a Value, String> {
        if let Some(e) = index.get(name) {
            return Ok(e);
        }
        if let Some(plist) = providers.get(name) {
            // Prefer a provider whose provided version satisfies the range.
            if !spec.trim().is_empty() {
                for (pname, pver) in plist {
                    if let Some(v) = pver {
                        if crate::meta::satisfies(v, spec).unwrap_or(false) {
                            if let Some(e) = index.get(pname) {
                                return Ok(e);
                            }
                        }
                    }
                }
            }
            if let Some((pname, _)) = plist.first() {
                if let Some(e) = index.get(pname) {
                    return Ok(e);
                }
            }
        }
        Err(crate::meta::not_found(name, index))
    }

    fn visit(
        name: &str,
        spec: &str,
        explicit: bool,
        index: &BTreeMap<String, Value>,
        installed: &BTreeMap<String, crate::db::PackageRecord>,
        providers: &BTreeMap<String, Vec<(String, Option<String>)>>,
        plan: &mut Vec<Value>,
        selected: &mut BTreeMap<String, Value>,
        visiting: &mut Vec<String>,
    ) -> Result<(), String> {
        let entry = entry_for(name, index, providers, spec)?.clone();
        let real = entry.get("name").and_then(|v| v.as_str()).unwrap_or(name).to_string();
        if let Some(pos) = visiting.iter().position(|x| x == &real) {
            let mut cycle = visiting[pos..].to_vec();
            cycle.push(real.clone());
            return Err(format!("Dependency cycle: {}", cycle.join(" -> ")));
        }
        let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0");
        if !satisfies(version, spec)? {
            let by = if let Some(last) = visiting.last() {
                last.clone()
            } else {
                "you".into()
            };
            return Err(format!(
                "{} {} does not satisfy '{}' (required by {})",
                name, version, spec, by
            ));
        }
        if selected.contains_key(&real) {
            return Ok(());
        }
        if !explicit {
            if let Some(inst) = installed.get(&real) {
                if satisfies(&inst.version, spec)? {
                    return Ok(());
                }
            }
        }
        check_arch(&entry)?;
        visiting.push(real.clone());
        let requires = entry.get("requires").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        for (dep, dep_spec_val) in requires {
            let dep_spec = dep_spec_val.as_str().unwrap_or("").to_string();
            visit(&dep, &dep_spec, false, index, installed, providers, plan, selected, visiting)?;
        }
        visiting.pop();
        let conflicts = entry.get("conflicts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for clash_val in conflicts {
            let clash = clash_val.as_str().unwrap_or("").to_string();
            let other = if index.contains_key(&clash) || providers.contains_key(&clash) {
                entry_for(&clash, index, providers, "")?
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&clash)
                    .to_string()
            } else {
                clash.clone()
            };
            if selected.contains_key(&other) || (installed.contains_key(&other) && other != real) {
                return Err(format!("{} conflicts with {}", real, other));
            }
        }
        selected.insert(real, entry.clone());
        plan.push(entry);
        Ok(())
    }

    let _ = r;
    for name in names {
        visit(
            &name.to_lowercase(),
            "",
            true,
            index,
            installed,
            &providers,
            &mut plan,
            &mut selected,
            &mut visiting,
        )?;
    }
    Ok(plan)
}

// Keep imports used even if refactored.
#[allow(dead_code)]
fn _unused(_: OnceLock<()>, _: Selected) {}
