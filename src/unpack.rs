use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::util::{chmod, chown, hex_encode, paths, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;

pub fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

pub fn validate_symlink_target(rel: &Path, target: &str, scope: &str) -> Result<(), String> {
    let rel_display = rel.to_string_lossy();
    if target.is_empty() || target.contains('\0') {
        return Err(format!("Refusing symlink {}: empty or invalid target", rel_display));
    }
    let root_parts: Vec<&str> = if scope == "system" { vec![] } else { vec!["usr", "local"] };
    if target.starts_with('/') {
        let mut current: Vec<String> = vec![];
        for part in target.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if current.is_empty() {
                    return Err(format!(
                        "Refusing symlink {}: target '{}' escapes install root",
                        rel_display, target
                    ));
                }
                current.pop();
            } else {
                current.push(part.to_string());
            }
        }
        let ok = current.len() >= root_parts.len()
            && root_parts.iter().enumerate().all(|(i, p)| current[i] == *p);
        if !ok {
            return Err(format!(
                "Refusing symlink {}: target '{}' escapes install root",
                rel_display, target
            ));
        }
        return Ok(());
    }
    let mut current: Vec<String> = root_parts.iter().map(|s| s.to_string()).collect();
    let rel_parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    for p in &rel_parts[..rel_parts.len().saturating_sub(1)] {
        current.push(p.clone());
    }
    for part in target.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if current.len() <= root_parts.len() {
                return Err(format!(
                    "Refusing symlink {}: target '{}' escapes install root",
                    rel_display, target
                ));
            }
            current.pop();
        } else {
            current.push(part.to_string());
        }
    }
    Ok(())
}

fn refuse_archive_symlink_parents(base: &Path, out: &Path) -> Result<(), String> {
    let rel = out.strip_prefix(base).map_err(|e| e.to_string())?;
    let parts: Vec<_> = rel.components().collect();
    let mut cur = base.to_path_buf();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur = cur.join(part);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to write through symlink in archive: {}",
                    rel.to_string_lossy().replace('\\', "/")
                ));
            }
        }
    }
    Ok(())
}

fn zip_owner(extra: Option<&[u8]>) -> Option<(u32, u32)> {
    let extra = extra?;
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        if pos + 4 + size > extra.len() {
            return None;
        }
        let data = &extra[pos + 4..pos + 4 + size];
        if header == 0x7875 && data.len() >= 3 && data[0] == 1 {
            let mut p = 1usize;
            let ulen = data[p] as usize;
            p += 1;
            if p + ulen >= data.len() {
                return None;
            }
            let mut uid = 0u32;
            for (i, b) in data[p..p + ulen].iter().enumerate() {
                uid |= (*b as u32) << (8 * i);
            }
            p += ulen;
            let glen = data[p] as usize;
            p += 1;
            if p + glen > data.len() {
                return None;
            }
            let mut gid = 0u32;
            for (i, b) in data[p..p + glen].iter().enumerate() {
                gid |= (*b as u32) << (8 * i);
            }
            return Some((uid, gid));
        }
        if header == 0x000d && data.len() >= 12 {
            let uid = u16::from_le_bytes([data[8], data[9]]) as u32;
            let gid = u16::from_le_bytes([data[10], data[11]]) as u32;
            return Some((uid, gid));
        }
        pos += 4 + size;
    }
    None
}

pub fn extract_zip(
    data: &[u8],
    dest: &Path,
    prefix: &str,
    strip_root: bool,
) -> Result<String, String> {
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    }
    fs::create_dir_all(dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    let want: Vec<String> = prefix
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|s| s.to_string())
        .collect();
    let mut total: u64 = 0;
    let mut count = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let cursor = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).map_err(|e| format!("bad zip archive: {}", e))?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = file.name().to_string();
        let parts: Vec<String> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .map(|s| s.to_string())
            .collect();
        let drive = name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':';
        if name.starts_with('/') || name.starts_with('\\') || parts.iter().any(|p| p == "..") || drive {
            return Err(format!("Unsafe path in archive: {}", name));
        }
        let mode = file.unix_mode().unwrap_or(0);
        let kind = if mode != 0 { mode & S_IFMT } else { 0 };
        let is_link = kind == S_IFLNK;
        if kind != 0 && kind != S_IFREG && kind != S_IFDIR && kind != S_IFLNK {
            return Err(format!(
                "Refusing non-regular file in archive: {} (devices, fifos and hardlinks are not allowed)",
                name
            ));
        }
        if (file.is_dir() && !is_link) || parts.is_empty() {
            continue;
        }
        let mut rel: Vec<String> = if strip_root && parts.len() > 1 {
            parts[1..].to_vec()
        } else {
            parts.clone()
        };
        if !want.is_empty() {
            if rel.len() >= want.len() && rel[..want.len()] == want[..] {
                rel = rel[want.len()..].to_vec();
            } else if parts.len() >= want.len() && parts[..want.len()] == want[..] {
                rel = parts[want.len()..].to_vec();
            } else {
                continue;
            }
        }
        if rel.is_empty() {
            continue;
        }
        let rel_posix = rel.join("/");
        if seen.contains(&rel_posix) {
            return Err(format!("Duplicate file in archive: {}", rel_posix));
        }
        seen.insert(rel_posix.clone());
        count += 1;
        total += file.size();
        if count > MAX_PACKAGE_FILES || total > MAX_PACKAGE_BYTES {
            return Err("Package archive is too large to unpack safely".into());
        }
        let mut out = dest.to_path_buf();
        for p in &rel {
            out.push(p);
        }
        refuse_archive_symlink_parents(dest, &out)?;
        if lexists(&out) {
            return Err(format!("Duplicate path in archive: {}", rel_posix));
        }
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
        if is_link {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            let target = String::from_utf8(buf)
                .map_err(|_| format!("Bad symlink target in archive: {}", rel_posix))?;
            if target.is_empty() || target.contains('\0') {
                return Err(format!(
                    "Refusing symlink in archive with invalid target: {}",
                    rel_posix
                ));
            }
            std::os::unix::fs::symlink(&target, &out).map_err(|e| format!("{}: {}", out.display(), e))?;
        } else {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            fs::write(&out, &buf).map_err(|e| format!("{}: {}", out.display(), e))?;
            if let Some((uid, gid)) = zip_owner(file.extra_data()) {
                chown(&out, uid, gid)?;
            }
            let perms = (mode & 0o7777).or_default();
            chmod(&out, perms)?;
        }
    }
    Ok(hex_encode(&Sha256::digest(data)))
}

trait OrDefault {
    fn or_default(self) -> u32;
}
impl OrDefault for u32 {
    fn or_default(self) -> u32 {
        if self == 0 { 0o644 } else { self }
    }
}

#[derive(Clone, Debug)]
pub struct PayloadItem {
    pub staged: PathBuf,
    pub rel: PathBuf,
    pub mode: u32,
    pub target: Option<String>,
    pub uid: u32,
    pub gid: u32,
}

fn collect_entries(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return,
    };
    let mut sorted: Vec<_> = entries.iter().map(|e| (e.file_name(), e.path())).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, path) in sorted {
        out.push(path.clone());
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                collect_entries(&path, out);
            }
        }
    }
}

fn rewrite_exec(value: &str, bin_names: &BTreeSet<String>, bin_dir: &Path) -> String {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.is_empty() {
        return String::new();
    }
    let first = parts[0];
    let base = Path::new(first).file_name().and_then(|s| s.to_str()).unwrap_or("");
    if bin_names.contains(base) {
        let mut out = vec![format!("{}/{}", bin_dir.display(), base)];
        out.extend(parts[1..].iter().map(|s| s.to_string()));
        out.join(" ")
    } else {
        parts.join(" ")
    }
}

pub fn payload_files(tree: &Path, meta: &Value) -> Result<Vec<PayloadItem>, String> {
    let p = paths();
    let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let scope = meta.get("scope").and_then(|v| v.as_str()).unwrap_or("local").to_lowercase();
    let install_root = if scope == "system" { p.system.clone() } else { p.install.clone() };
    let files_dir = tree.join("files");
    let mut payload: Vec<PayloadItem> = Vec::new();
    if files_dir.is_dir() {
        let mut entries = Vec::new();
        collect_entries(&files_dir, &mut entries);
        entries.sort();
        for staged in entries {
            let rel = match staged.strip_prefix(&files_dir) {
                Ok(r) => r.to_path_buf(),
                Err(_) => continue,
            };
            if let Ok(meta_st) = fs::symlink_metadata(&staged) {
                if meta_st.file_type().is_symlink() {
                    let target = fs::read_link(&staged)
                        .map_err(|e| format!("{}: {}", staged.display(), e))?
                        .to_string_lossy()
                        .to_string();
                    validate_symlink_target(&rel, &target, &scope)?;
                    payload.push(PayloadItem {
                        staged,
                        rel,
                        mode: 0o777,
                        target: Some(target),
                        uid: meta_st.uid(),
                        gid: meta_st.gid(),
                    });
                } else if meta_st.is_file() {
                    let mut mode = meta_st.mode() & 0o7777;
                    let rel_parts: Vec<String> = rel
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                            _ => None,
                        })
                        .collect();
                    let in_bin_parent = rel_parts[..rel_parts.len().saturating_sub(1)]
                        .iter()
                        .any(|x| x == "bin" || x == "sbin");
                    if rel_parts.first().map(|s| s == "bin").unwrap_or(false)
                        || (scope == "system" && in_bin_parent)
                    {
                        mode |= 0o111;
                    }
                    if mode == 0 {
                        mode = 0o644;
                    }
                    payload.push(PayloadItem {
                        staged,
                        rel,
                        mode,
                        target: None,
                        uid: meta_st.uid(),
                        gid: meta_st.gid(),
                    });
                }
            }
        }
    }
    if payload.is_empty() && scope == "system" {
        return Err(format!(
            "{}: system-scope package must ship a files/ payload tree that mirrors /",
            name
        ));
    }
    if payload.is_empty() {
        let binary = tree.join(&name);
        if let Ok(st) = fs::symlink_metadata(&binary) {
            if st.is_file() && !st.file_type().is_symlink() {
                payload.push(PayloadItem {
                    staged: binary,
                    rel: PathBuf::from("bin").join(&name),
                    mode: 0o755,
                    target: None,
                    uid: st.uid(),
                    gid: st.gid(),
                });
            }
        }
        let icon_field = meta.get("icon").and_then(|v| v.as_str()).unwrap_or("");
        let mut wanted_icons: BTreeSet<String> = BTreeSet::new();
        wanted_icons.insert(name.clone());
        if !icon_field.is_empty() {
            if let Some(stem) = Path::new(icon_field).file_stem().and_then(|s| s.to_str()) {
                wanted_icons.insert(stem.to_string());
            }
        }
        let entries: Vec<_> = match fs::read_dir(tree) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
            Err(_) => vec![],
        };
        let mut desktops: Vec<PathBuf> = entries
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("desktop"))
            .cloned()
            .collect();
        desktops.sort();
        for desktop in desktops {
            let st = match fs::symlink_metadata(&desktop) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if st.file_type().is_symlink() {
                continue;
            }
            let fname = desktop.file_name().unwrap().to_string_lossy().to_string();
            payload.push(PayloadItem {
                staged: desktop.clone(),
                rel: PathBuf::from("share/applications").join(format!("aircake-{}", fname)),
                mode: 0o644,
                target: None,
                uid: st.uid(),
                gid: st.gid(),
            });
            if let Ok(text) = fs::read_to_string(&desktop) {
                for line in text.lines() {
                    if let Some((key, value)) = line.split_once('=') {
                        if key == "Icon" {
                            if let Some(stem) = Path::new(value.trim()).file_stem().and_then(|s| s.to_str()) {
                                wanted_icons.insert(stem.to_string());
                            }
                        }
                    }
                }
            }
        }
        let mut svgs: Vec<PathBuf> = entries
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("svg"))
            .cloned()
            .collect();
        let mut pngs: Vec<PathBuf> = entries
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("png"))
            .cloned()
            .collect();
        svgs.sort();
        pngs.sort();
        for icon in svgs.into_iter().chain(pngs.into_iter()) {
            let st = match fs::symlink_metadata(&icon) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if st.file_type().is_symlink() {
                continue;
            }
            let stem = icon.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if wanted_icons.contains(stem) {
                payload.push(PayloadItem {
                    staged: icon.clone(),
                    rel: PathBuf::from("share/icons/hicolor/scalable/apps")
                        .join(icon.file_name().unwrap()),
                    mode: 0o644,
                    target: None,
                    uid: st.uid(),
                    gid: st.gid(),
                });
            }
        }
    }
    if payload.is_empty() {
        if tree.join("aircake.sh").exists() {
            return Err(format!(
                "{} only ships an aircake.sh install script, and aircake no longer runs package code. Ship a files/ payload tree instead (see docs/aircake.md).",
                name
            ));
        }
        return Err(format!("{} has no installable payload (no files/ tree)", name));
    }
    let mut bin_names: BTreeSet<String> = BTreeSet::new();
    for item in &payload {
        if item.target.is_none() {
            let rel_parts: Vec<String> = item
                .rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                    _ => None,
                })
                .collect();
            let in_bin_parent = rel_parts[..rel_parts.len().saturating_sub(1)]
                .iter()
                .any(|x| x == "bin" || x == "sbin");
            if in_bin_parent {
                if let Some(fname) = item.rel.file_name().and_then(|s| s.to_str()) {
                    bin_names.insert(fname.to_string());
                }
            }
        }
    }
    let bin_dir = install_root.join("bin");
    let mut rewritten = Vec::new();
    for mut item in payload {
        if item.target.is_none()
            && item.rel.extension().and_then(|e| e.to_str()) == Some("desktop")
            && !bin_names.is_empty()
        {
            let text = fs::read_to_string(&item.staged).unwrap_or_default();
            let mut lines_out: Vec<String> = Vec::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k == "Exec" || k == "TryExec" {
                        lines_out.push(format!("{}={}", k, rewrite_exec(v.trim(), &bin_names, &bin_dir)));
                        continue;
                    }
                }
                lines_out.push(line.to_string());
            }
            let new_text = lines_out.join("\n") + "\n";
            let fixed_name = format!(
                "{}.aircake-fixed",
                item.staged.file_name().unwrap().to_string_lossy()
            );
            let fixed = item.staged.with_file_name(fixed_name);
            fs::write(&fixed, new_text).map_err(|e| format!("{}: {}", fixed.display(), e))?;
            chmod(&fixed, item.mode)?;
            item.staged = fixed;
        }
        rewritten.push(item);
    }
    Ok(rewritten)
}

pub fn prune_empty_parents(parent: &Path, stop: &Path) {
    let mut current = parent.to_path_buf();
    while current != stop && current.starts_with(stop) {
        if fs::remove_dir(&current).is_err() {
            break;
        }
        match current.parent() {
            Some(p) => current = p.to_path_buf(),
            None => break,
        }
    }
}


