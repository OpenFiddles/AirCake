use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::db::{
    db_packages_value, load_db, sync_compat_files, ConffileRecord, FileRecord, LinkRecord,
    PackageRecord, WriterLock, acquire_writer_lock, parse_mode, release_writer_lock, save_db,
};
use crate::forge::ForgeClient;
use crate::meta::{check_arch, normalize_meta, resolve, tree_hash_dir};
use crate::unpack::{extract_zip, lexists, payload_files, prune_empty_parents, validate_symlink_target};
use crate::util::{
    chmod, chown, fsync_dir, fsync_path, hex_encode, load_json, now_secs, paths, random_bytes,
    save_json, write_json_durable,
};

fn sha256_bytes(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(sha256_bytes(&bytes))
}

fn trunc12(s: &str) -> String {
    s.chars().take(12).collect()
}

fn refuse_symlink_parents(dest: &Path) -> Result<(), String> {
    let p = paths();
    let root = p.system;
    let rel = dest
        .parent()
        .and_then(|par| par.strip_prefix(&root).ok())
        .ok_or_else(|| format!("Refusing to write outside AIRCAKE_ROOT: {}", dest.display()))?;
    if fs::symlink_metadata(&root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!("Refusing to write through symlink: {}", root.display()));
    }
    let mut cur = root.clone();
    for part in rel.components() {
        cur = cur.join(part);
        if fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!("Refusing to write through symlink: {}", cur.display()));
        }
    }
    Ok(())
}

// ------------------------------------------------------------ transaction

fn backup_for_transaction(target: &Path, backup_path: &Path) -> Result<Value, String> {
    if lexists(target) {
        let meta = fs::symlink_metadata(target).map_err(|e| format!("{}: {}", target.display(), e))?;
        if meta.file_type().is_symlink() {
            let link = fs::read_link(target)
                .map_err(|e| format!("{}: {}", target.display(), e))?
                .to_string_lossy()
                .to_string();
            return Ok(json!({"kind": "symlink", "target": link}));
        }
        fs::copy(target, backup_path).map_err(|e| format!("{}: {}", target.display(), e))?;
        let _ = chmod(backup_path, meta.mode() & 0o7777);
        fsync_path(backup_path);
        return Ok(json!({
            "kind": "file",
            "path": backup_path.to_string_lossy(),
            "uid": meta.uid(),
            "gid": meta.gid(),
            "mode": meta.mode() & 0o7777,
        }));
    }
    Ok(json!({"kind": "none"}))
}

pub fn cleanup_transaction(journal_path: &Path, txn_dir: &Path) {
    let _ = fs::remove_file(journal_path);
    let _ = fs::remove_dir_all(txn_dir);
    if let Some(parent) = journal_path.parent() {
        fsync_dir(parent);
    }
}

fn restore_db_file(entry: &Value) -> Result<(), String> {
    let path = PathBuf::from(entry.get("path").and_then(|v| v.as_str()).unwrap_or(""));
    if let Some(backup) = entry.get("backup").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
        let tmp = path.with_file_name(format!("{}.aircake-restore", name));
        fs::copy(backup, &tmp).map_err(|e| format!("{}: {}", path.display(), e))?;
        fs::rename(&tmp, &path).map_err(|e| format!("{}: {}", path.display(), e))?;
        fsync_path(&path);
    } else if lexists(&path) {
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

fn rollback_transaction(journal: &Value, journal_path: &Path) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();
    if let Some(actions) = journal.get("actions").and_then(|v| v.as_array()) {
        for action in actions.iter().rev() {
            let target = PathBuf::from(action.get("target").and_then(|v| v.as_str()).unwrap_or(""));
            let backup = action.get("backup").cloned().unwrap_or_else(|| json!({"kind": "none"}));
            let kind = backup.get("kind").and_then(|v| v.as_str()).unwrap_or("none");
            let res: Result<(), String> = (|| {
                match kind {
                    "symlink" => {
                        if lexists(&target) {
                            let _ = fs::remove_file(&target);
                        }
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let link = backup.get("target").and_then(|v| v.as_str()).unwrap_or("");
                        std::os::unix::fs::symlink(link, &target).map_err(|e| e.to_string())?;
                    }
                    "file" => {
                        if lexists(&target) {
                            let _ = fs::remove_file(&target);
                        }
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let backup_path = backup.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        let name = target.file_name().unwrap_or_default().to_string_lossy().to_string();
                        let tmp = target.with_file_name(format!("{}.aircake-restore", name));
                        fs::copy(backup_path, &tmp).map_err(|e| e.to_string())?;
                        if let (Some(uid), Some(gid)) = (
                            backup.get("uid").and_then(|v| v.as_i64()),
                            backup.get("gid").and_then(|v| v.as_i64()),
                        ) {
                            let _ = chown(&tmp, uid as u32, gid as u32);
                        }
                        if let Some(mode) = backup.get("mode").and_then(|v| v.as_u64()) {
                            let _ = chmod(&tmp, mode as u32);
                        }
                        fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
                        fsync_path(&target);
                    }
                    _ => {
                        if action.get("kind").and_then(|v| v.as_str()) != Some("remove") && lexists(&target) {
                            let _ = fs::remove_file(&target);
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = res {
                errors.push(format!("{}: {}", target.display(), e));
            }
        }
    }
    if let Some(db_backups) = journal.get("db_backups").and_then(|v| v.as_array()) {
        for entry in db_backups.iter().rev() {
            if let Err(e) = restore_db_file(entry) {
                errors.push(format!(
                    "{}: {}",
                    entry.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                    e
                ));
            }
        }
    }
    if let Some(pkg_dir) = journal.get("package_dir") {
        if pkg_dir.get("created").and_then(|v| v.as_bool()).unwrap_or(false) {
            if let Some(p) = pkg_dir.get("path").and_then(|v| v.as_str()) {
                let _ = fs::remove_dir(p);
            }
        }
    }
    if let Some(created) = journal.get("created_dirs").and_then(|v| v.as_array()) {
        let mut dirs: Vec<PathBuf> = created
            .iter()
            .filter_map(|v| v.as_str())
            .map(PathBuf::from)
            .collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = fs::remove_dir(&d);
        }
    }
    if !errors.is_empty() {
        return Err(format!("Could not roll back interrupted transaction: {}", errors[0]));
    }
    cleanup_transaction(journal_path, &paths().transaction_dir);
    Ok(())
}

pub fn recover_pending_transaction() -> Result<bool, String> {
    let p = paths();
    let journal_path = p.journal;
    if !journal_path.exists() {
        if p.transaction_dir.exists() {
            let _ = fs::remove_dir_all(&p.transaction_dir);
        }
        return Ok(false);
    }
    let text = fs::read_to_string(&journal_path).map_err(|e| e.to_string())?;
    let journal: Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "Transaction journal {} is unreadable ({}); refusing to continue until it is fixed or removed",
            journal_path.display(),
            e
        )
    })?;
    if !journal.is_object() {
        return Err(format!(
            "Transaction journal {} is unreadable (journal is not a JSON object); refusing to continue until it is fixed or removed",
            journal_path.display()
        ));
    }
    let name = journal
        .get("package")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown package")
        .to_string();
    if journal.get("phase").and_then(|v| v.as_str()) == Some("committed") {
        cleanup_transaction(&journal_path, &p.transaction_dir);
        println!("[AirCake] Recovered interrupted transaction: kept committed install of {}.", name);
    } else {
        rollback_transaction(&journal, &journal_path)?;
        println!("[AirCake] Recovered interrupted transaction: rolled back incomplete install of {}.", name);
    }
    Ok(true)
}

pub fn recover_if_needed() -> Result<(), String> {
    if !paths().journal.exists() {
        return Ok(());
    }
    let lock = match acquire_writer_lock() {
        Ok(l) => l,
        Err(_) => return Ok(()),
    };
    let result = recover_pending_transaction();
    release_writer_lock(&lock);
    result.map(|_| ())
}

// ----------------------------------------------------------- accounts

struct AccountPlan {
    groups: Vec<Value>,
    users: Vec<Value>,
    appends: Vec<(PathBuf, String)>,
    state_path: PathBuf,
    state: Value,
}

fn read_lines_set(path: &Path, field: usize) -> (BTreeSet<String>, BTreeSet<i64>, String) {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if let Some(n) = parts.first() {
            names.insert(n.to_string());
        }
        if let Some(v) = parts.get(field) {
            if let Ok(id) = v.parse::<i64>() {
                ids.insert(id);
            }
        }
    }
    (names, ids, text)
}

fn entry_name(item: &Value) -> Option<String> {
    match item {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Object(o) => o.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()),
        _ => None,
    }
}

fn lowest_free(used: &BTreeSet<i64>, reserved: &BTreeSet<i64>, lo: i64, hi: i64) -> Option<i64> {
    for id in lo..=hi {
        if !used.contains(&id) && !reserved.contains(&id) {
            return Some(id);
        }
    }
    None
}

fn plan_accounts(meta: &Value, root: &Path) -> Result<Option<AccountPlan>, String> {
    let groups_meta = meta.get("groups").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let users_meta = meta.get("users").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if groups_meta.is_empty() && users_meta.is_empty() {
        return Ok(None);
    }
    let base = root.join("var/lib/aircake");
    let state_path = base.join("accounts.json");
    let mut state = load_json(&state_path, json!({"uids": [], "gids": []}));
    if !state.is_object() {
        state = json!({"uids": [], "gids": []});
    }
    let reserved_gids: BTreeSet<i64> = state
        .get("gids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default();
    let reserved_uids: BTreeSet<i64> = state
        .get("uids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default();

    let group_path = root.join("etc/group");
    let passwd_path = root.join("etc/passwd");
    let shadow_path = root.join("etc/shadow");
    let gshadow_path = root.join("etc/gshadow");
    let (existing_group_names, existing_gids, _) = read_lines_set(&group_path, 2);
    let (existing_user_names, mut existing_uids, _) = read_lines_set(&passwd_path, 2);
    let (existing_group_shadow_names, _, _) = read_lines_set(&gshadow_path, 0);
    let (existing_shadow_names, _, _) = read_lines_set(&shadow_path, 0);

    let mut used_gids = existing_gids.clone();
    let mut used_uids = existing_uids.clone();
    let mut new_reserved_gids = reserved_gids.clone();
    let mut new_reserved_uids = reserved_uids.clone();
    let mut group_appends: BTreeMap<String, (i64, String)> = BTreeMap::new(); // name -> (gid, line)
    let mut groups_out: Vec<Value> = Vec::new();
    let mut group_name_to_gid: BTreeMap<String, i64> = BTreeMap::new();
    // Existing group name -> gid
    if let Ok(text) = fs::read_to_string(&group_path) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(gid) = parts[2].parse::<i64>() {
                    group_name_to_gid.insert(parts[0].to_string(), gid);
                }
            }
        }
    }
    for item in &groups_meta {
        let gname = entry_name(item).ok_or_else(|| "group entry needs a name".to_string())?;
        let explicit_gid = item.get("gid").and_then(|v| v.as_i64());
        if existing_group_names.contains(&gname) {
            let gid = group_name_to_gid.get(&gname).copied().unwrap_or(0);
            groups_out.push(json!({"name": gname, "gid": gid, "created": false}));
            continue;
        }
        let gid = match explicit_gid {
            Some(g) => {
                if used_gids.contains(&g) && !group_appends.contains_key(&gname) {
                    return Err(format!("gid {} is already used", g));
                }
                g
            }
            None => lowest_free(&used_gids, &new_reserved_gids, 100, 999)
                .ok_or_else(|| "no free gid in 100..999".to_string())?,
        };
        used_gids.insert(gid);
        new_reserved_gids.insert(gid);
        group_name_to_gid.insert(gname.clone(), gid);
        group_appends.insert(gname.clone(), (gid, format!("{}:x:{}:", gname, gid)));
        groups_out.push(json!({"name": gname, "gid": gid, "created": true}));
    }

    let mut user_out: Vec<Value> = Vec::new();
    let mut passwd_appends: Vec<String> = Vec::new();
    let mut shadow_appends: Vec<String> = Vec::new();
    let mut existing_user_gid: BTreeMap<String, i64> = BTreeMap::new();
    if let Ok(text) = fs::read_to_string(&passwd_path) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 {
                if let Ok(uid) = parts[2].parse::<i64>() {
                    existing_uids.insert(uid);
                }
                if let Ok(gid) = parts[3].parse::<i64>() {
                    existing_user_gid.insert(parts[0].to_string(), gid);
                }
            }
        }
    }
    for item in &users_meta {
        let uname = entry_name(item).ok_or_else(|| "user entry needs a name".to_string())?;
        if existing_user_names.contains(&uname) {
            let uid = existing_uids.iter().next().copied().unwrap_or(0);
            // Find actual uid from passwd file
            let mut actual_uid = uid;
            if let Ok(text) = fs::read_to_string(&passwd_path) {
                for line in text.lines() {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.first() == Some(&uname.as_str()) && parts.len() >= 3 {
                        if let Ok(u) = parts[2].parse::<i64>() {
                            actual_uid = u;
                        }
                    }
                }
            }
            user_out.push(json!({"name": uname, "uid": actual_uid, "created": false}));
            continue;
        }
        let explicit_uid = item.get("uid").and_then(|v| v.as_i64());
        let uid = match explicit_uid {
            Some(u) => {
                if used_uids.contains(&u) {
                    return Err(format!("uid {} is already used", u));
                }
                u
            }
            None => lowest_free(&used_uids, &new_reserved_uids, 100, 999)
                .ok_or_else(|| "no free uid in 100..999".to_string())?,
        };
        let gid = match item.get("gid") {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(uid),
            Some(Value::String(s)) => {
                if let Ok(g) = s.parse::<i64>() {
                    g
                } else {
                    *group_name_to_gid.get(s).ok_or_else(|| format!("unknown group '{}'", s))?
                }
            }
            _ => {
                if let Some(g) = group_name_to_gid.get(&uname) {
                    *g
                } else {
                    // Create an implicit same-name group.
                    let g = lowest_free(&used_gids, &new_reserved_gids, 100, 999)
                        .ok_or_else(|| "no free gid in 100..999".to_string())?;
                    used_gids.insert(g);
                    new_reserved_gids.insert(g);
                    group_name_to_gid.insert(uname.clone(), g);
                    group_appends.insert(uname.clone(), (g, format!("{}:x:{}:", uname, g)));
                    groups_out.push(json!({"name": uname, "gid": g, "created": true}));
                    g
                }
            }
        };
        let home = item
            .get("home")
            .and_then(|v| v.as_str())
            .unwrap_or("/nonexistent")
            .to_string();
        let shell = item
            .get("shell")
            .and_then(|v| v.as_str())
            .unwrap_or("/sbin/nologin")
            .to_string();
        used_uids.insert(uid);
        new_reserved_uids.insert(uid);
        existing_user_gid.insert(uname.clone(), gid);
        passwd_appends.push(format!("{}:x:{}:{}:{}:{}:{}", uname, uid, gid, uname, home, shell));
        if !existing_shadow_names.contains(&uname) {
            shadow_appends.push(format!("{}:!:::::::", uname));
        }
        user_out.push(json!({"name": uname, "uid": uid, "gid": gid, "home": home, "shell": shell, "created": true}));
    }

    let mut appends: Vec<(PathBuf, String)> = Vec::new();
    if !group_appends.is_empty() {
        let mut lines: Vec<String> = Vec::new();
        for (gname, (_, line)) in &group_appends {
            lines.push(line.clone());
            if gshadow_path.exists() && !existing_group_shadow_names.contains(gname) {
                appends.push((gshadow_path.clone(), format!("{}:!::", gname)));
            }
        }
        appends.push((group_path.clone(), lines.join("\n") + "\n"));
    }
    if !passwd_appends.is_empty() {
        appends.push((passwd_path.clone(), passwd_appends.join("\n") + "\n"));
        if shadow_path.exists() && !shadow_appends.is_empty() {
            appends.push((shadow_path.clone(), shadow_appends.join("\n") + "\n"));
        }
    }
    let mut uids: Vec<i64> = new_reserved_uids.iter().copied().collect();
    let mut gids: Vec<i64> = new_reserved_gids.iter().copied().collect();
    uids.sort();
    gids.sort();
    state = json!({"uids": uids, "gids": gids});
    Ok(Some(AccountPlan {
        groups: groups_out,
        users: user_out,
        appends,
        state_path,
        state,
    }))
}

fn apply_account_plan(plan: &AccountPlan) -> Result<(), String> {
    save_json(&plan.state_path, &plan.state)?;
    for (path, text) in &plan.appends {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("{}: {}", path.display(), e))?;
        // Ensure a trailing newline exists before appending.
        let existing = fs::read_to_string(path).unwrap_or_default();
        if !existing.is_empty() && !existing.ends_with('\n') {
            f.write_all(b"\n").map_err(|e| e.to_string())?;
        }
        f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn remove_account_entries(record: &PackageRecord) {
    let root = paths().system;
    let remove_names = |path: &Path, names: &BTreeSet<String>| {
        if names.is_empty() {
            return;
        }
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return,
        };
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| {
                let first = line.split(':').next().unwrap_or("");
                !names.contains(first)
            })
            .collect();
        let out = if kept.is_empty() { String::new() } else { kept.join("\n") + "\n" };
        let _ = fs::write(path, out);
    };
    let user_names: BTreeSet<String> = record
        .users
        .as_ref()
        .map(|u| {
            u.iter()
                .filter(|v| v.get("created").and_then(|c| c.as_bool()).unwrap_or(false))
                .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let group_names: BTreeSet<String> = record
        .groups
        .as_ref()
        .map(|g| {
            g.iter()
                .filter(|v| v.get("created").and_then(|c| c.as_bool()).unwrap_or(false))
                .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    remove_names(&root.join("etc/passwd"), &user_names);
    remove_names(&root.join("etc/shadow"), &user_names);
    remove_names(&root.join("etc/group"), &group_names);
    remove_names(&root.join("etc/gshadow"), &group_names);
}

// ---------------------------------------------------------- hooks/triggers

fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return if p.is_file() { Some(p) } else { None };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(cmd);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

fn default_action_for_path(path: &str) -> Option<&'static str> {
    if path.starts_with("/usr/share/fonts") {
        Some("font-cache")
    } else if path.starts_with("/usr/share/icons") {
        Some("icon-cache")
    } else if path.starts_with("/usr/share/applications") {
        Some("desktop-database")
    } else if path.starts_with("/usr/lib") || path.starts_with("/lib") {
        Some("ldconfig")
    } else if path.starts_with("/etc/ssl/certs") {
        Some("ca-certificates")
    } else if path.starts_with("/lib/modules") {
        Some("initramfs")
    } else {
        None
    }
}

fn run_named_action(action: &str, root: &Path) -> (String, String) {
    let is_scratch = std::env::var("AIRCAKE_ROOT").map(|v| !v.is_empty()).unwrap_or(false);
    let run = |cmd: &str, args: &[String]| -> (String, String) {
        match which(cmd) {
            None => ("skipped".into(), format!("{} not found", cmd)),
            Some(_) => match Command::new(cmd).args(args).output() {
                Ok(out) if out.status.success() => ("ok".into(), String::new()),
                Ok(out) => ("failed".into(), format!("exit {:?}", out.status.code())),
                Err(e) => ("failed".into(), e.to_string()),
            },
        }
    };
    match action {
        "ldconfig" => {
            if is_scratch {
                ("skipped".into(), "scratch root".into())
            } else {
                run("ldconfig", &[])
            }
        }
        "font-cache" => {
            if is_scratch {
                ("skipped".into(), "scratch root".into())
            } else {
                run("fc-cache", &["-f".to_string()])
            }
        }
        "ca-certificates" => {
            if is_scratch {
                ("skipped".into(), "scratch root".into())
            } else {
                run("update-ca-certificates", &[])
            }
        }
        "icon-cache" => {
            let dir = root.join("usr/share/icons/hicolor");
            if !dir.is_dir() {
                return ("skipped".into(), format!("{} is missing", dir.display()));
            }
            run("gtk-update-icon-cache", &["-q".into(), "-t".into(), dir.to_string_lossy().to_string()])
        }
        "desktop-database" => {
            let dir = root.join("usr/share/applications");
            if !dir.is_dir() {
                return ("skipped".into(), format!("{} is missing", dir.display()));
            }
            run("update-desktop-database", &[dir.to_string_lossy().to_string()])
        }
        "initramfs" => {
            if is_scratch {
                ("skipped".into(), "scratch root".into())
            } else {
                run("mkinitfs", &[])
            }
        }
        other => ("skipped".into(), format!("unknown action {}", other)),
    }
}

pub fn run_hooks(
    package: &str,
    own_hooks: &[String],
    touched_paths: &[String],
) -> Result<(), String> {
    let p = paths();
    let mut actions: Vec<String> = Vec::new();
    for h in own_hooks {
        if !actions.contains(h) {
            actions.push(h.clone());
        }
    }
    if let Ok(packages) = load_db() {
        for rec in packages.values() {
            if let Some(triggers) = &rec.triggers {
                for t in triggers {
                    let (path, action) = match t {
                        Value::String(s) => (s.clone(), default_action_for_path(s).map(|a| a.to_string())),
                        Value::Object(o) => {
                            let path = o.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let action = o
                                .get("action")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                                .or_else(|| default_action_for_path(&path).map(|a| a.to_string()));
                            (path, action)
                        }
                        _ => continue,
                    };
                    if path.is_empty() {
                        continue;
                    }
                    let prefix = format!("{}/", path.trim_end_matches('/'));
                    let matched = touched_paths.iter().any(|tp| {
                        if tp == &path || tp.starts_with(&prefix) {
                            return true;
                        }
                        if let Ok(rel) = Path::new(tp).strip_prefix(&p.system) {
                            let r = format!("/{}", rel.to_string_lossy());
                            return r == path || r.starts_with(&prefix);
                        }
                        false
                    });
                    if matched {
                        if let Some(action) = action {
                            if !actions.contains(&action) {
                                actions.push(action);
                            }
                        }
                    }
                }
            }
        }
    }
    let root = p.system.clone();
    for action in actions {
        let (status, detail) = run_named_action(&action, &root);
        let line = format!(
            "{:.0}\t{}\t{}\t{}\t{}\n",
            now_secs(),
            package,
            action,
            status,
            detail
        );
        if let Some(parent) = p.base.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::create_dir_all(&p.base);
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p.base.join("hooks.log")) {
            let _ = f.write_all(line.as_bytes());
        }
        println!("[AirCake] Hook {}: {}", action, status);
    }
    Ok(())
}

fn refresh_sycoca() {
    let is_scratch = std::env::var("AIRCAKE_ROOT").map(|v| !v.is_empty()).unwrap_or(false);
    if is_scratch || !Path::new("/dev/null").exists() {
        return;
    }
    if which("kbuildsycoca6").is_some() {
        let _ = Command::new("kbuildsycoca6")
            .arg("--noincremental")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

// -------------------------------------------------------------- install

struct Action {
    staged: PathBuf,
    dest: PathBuf,
    mode: u32,
    kind: String,
    target: Option<String>,
    uid: u32,
    gid: u32,
    rel: PathBuf,
}

fn stage_tree_hash(path: &Path) -> String {
    tree_hash_dir(path)
}

pub fn install_entry(
    client: &ForgeClient,
    entry: &Value,
    reason: &str,
    index: &BTreeMap<String, Value>,
    depth: usize,
) -> Result<PackageRecord, String> {
    let p = paths();
    let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let airp_path = entry.get("_airp_path").and_then(|v| v.as_str()).map(|s| s.to_string());
    let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let url_airp = !url.is_empty() && airp_path.is_none();

    let (data, commit, prefix): (Vec<u8>, String, String) = if url_airp {
        let data = client.fetch_url_airp(entry)?;
        let commit = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
        (data, commit, String::new())
    } else if let Some(path) = &airp_path {
        let data = fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        let commit = sha256_bytes(&data);
        (data, commit, String::new())
    } else {
        client.fetch_archive(entry)?
    };

    let stage = p.staging.join(&name);
    let result: Result<PackageRecord, String> = (|| {
        let archive_digest = extract_zip(
            &data,
            &stage,
            &prefix,
            airp_path.is_none() && !url_airp,
        )?;
        if let Some(expected) = entry.get("sha256").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            if airp_path.is_none() && !url_airp {
                let actual = stage_tree_hash(&stage);
                if actual != expected {
                    return Err(format!(
                        "{}: package tree hash mismatch (index says {}…, downloaded {}…). Refusing to install.",
                        name,
                        trunc12(expected),
                        trunc12(&actual)
                    ));
                }
            }
        }
        let meta_file = stage.join("package.json");
        if fs::symlink_metadata(&meta_file)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!("{}: package.json in the archive is a symlink", name));
        }
        let mut inner_meta: Option<Value> = None;
        let meta: Value = if meta_file.exists() {
            let text = fs::read_to_string(&meta_file).map_err(|e| format!("{}: {}", meta_file.display(), e))?;
            let raw: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {}", meta_file.display(), e))?;
            let normalized = normalize_meta(&raw, &format!("{} package.json", name))?;
            let inner_name = normalized.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if inner_name != name {
                return Err(format!("Package folder says {}, index says {}", inner_name, name));
            }
            let mut merged = entry.as_object().cloned().unwrap_or_default();
            if let Some(obj) = normalized.as_object() {
                for (k, v) in obj {
                    merged.insert(k.clone(), v.clone());
                }
            }
            merged.insert("_source".into(), entry.get("_source").cloned().unwrap_or(Value::Null));
            merged.insert("_source_name".into(), entry.get("_source_name").cloned().unwrap_or(Value::Null));
            inner_meta = Some(normalized);
            Value::Object(merged)
        } else {
            entry.clone()
        };
        let scope = meta.get("scope").and_then(|v| v.as_str()).unwrap_or("local").to_lowercase();
        if scope != "local" && scope != "system" {
            return Err(format!("{}: unknown package scope '{}'", name, scope));
        }
        if scope == "system" {
            if airp_path.is_some() {
                let has_inner = inner_meta
                    .as_ref()
                    .and_then(|m| m.get("sha256"))
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if !has_inner {
                    return Err(format!(
                        "{}: system-scope .airp is unsigned (package.json has no sha256 payload hash); refusing to install.",
                        name
                    ));
                }
            } else if entry.get("sha256").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
                return Err(format!(
                    "{}: system-scope package is unsigned (index entry has no sha256 hash); refusing to install.",
                    name
                ));
            }
        }
        check_arch(&meta)?;
        if airp_path.is_some() || url_airp {
            if let Some(sh) = inner_meta.as_ref().and_then(|m| m.get("sha256")).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                let payload_dir = stage.join("files");
                let actual = if payload_dir.is_dir() { tree_hash_dir(&payload_dir) } else { String::new() };
                if actual != sh {
                    return Err(format!(
                        "{}: .airp payload hash mismatch (package.json says {}…, archive holds {}…). Refusing to install.",
                        name,
                        trunc12(sh),
                        trunc12(&actual)
                    ));
                }
            }
        }
        if depth == 0 {
            let requires_map = meta.get("requires").and_then(|v| v.as_object()).cloned().unwrap_or_default();
            if !requires_map.is_empty() {
                let dep_names: Vec<String> = requires_map.keys().cloned().collect();
                let installed = load_db()?;
                for dep_entry in resolve(&dep_names, index, &installed)? {
                    let dep_name = dep_entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if dep_name != name {
                        install_entry(client, &dep_entry, "dependency", index, depth + 1)?;
                    }
                }
            }
        }
        let payload = payload_files(&stage, &meta)?;
        let packages = load_db()?;
        let mut owners: BTreeMap<String, String> = BTreeMap::new();
        for (pkg_name, rec) in &packages {
            for path in rec.package_paths() {
                owners.insert(path, pkg_name.clone());
            }
        }
        let install_root = if scope == "system" { p.system.clone() } else { p.install.clone() };
        let mut actions: Vec<Action> = Vec::new();
        for item in payload {
            let dest = install_root.join(&item.rel);
            actions.push(Action {
                staged: item.staged,
                dest,
                mode: item.mode,
                kind: if item.target.is_some() { "symlink".into() } else { "file".into() },
                target: item.target,
                uid: item.uid,
                gid: item.gid,
                rel: item.rel,
            });
        }
        for action in &actions {
            let dest_str = action.dest.to_string_lossy().to_string();
            if let Some(owner) = owners.get(&dest_str) {
                if owner != &name {
                    return Err(format!(
                        "{} is already owned by {}; refusing to overwrite",
                        dest_str, owner
                    ));
                }
            }
            if lexists(&action.dest) && !owners.contains_key(&dest_str) {
                return Err(format!(
                    "{} exists and no package owns it; refusing to overwrite",
                    dest_str
                ));
            }
            refuse_symlink_parents(&action.dest)?;
        }
        let old = packages.get(&name).cloned().unwrap_or_default();
        let old_exists = packages.contains_key(&name);
        let old_scope = if old.scope.is_empty() { "local".to_string() } else { old.scope.clone() };
        let old_root = if old_scope == "system" { p.system.clone() } else { p.install.clone() };

        // Conffiles: etc/* files keep edited copies and drop new ones beside them.
        let mut main_actions: Vec<Action> = Vec::new();
        let mut extra_actions: Vec<Action> = Vec::new();
        let mut kept_files: Vec<FileRecord> = Vec::new();
        let mut conffile_records: Vec<ConffileRecord> = Vec::new();
        for action in actions {
            let rel_first = action
                .rel
                .components()
                .next()
                .map(|c| c.as_os_str() == "etc")
                .unwrap_or(false);
            if action.kind == "file" && rel_first {
                let dest_str = action.dest.to_string_lossy().to_string();
                let old_shipped = old
                    .conffile_for(&dest_str)
                    .map(|c| c.sha256.clone())
                    .or_else(|| old.files.iter().find(|f| f.path == dest_str).map(|f| f.sha256.clone()));
                let dest_meta = fs::symlink_metadata(&action.dest).ok();
                let dest_is_file = dest_meta
                    .as_ref()
                    .map(|m| m.is_file() && !m.file_type().is_symlink())
                    .unwrap_or(false);
                let new_shipped = sha256_file(&action.staged)?;
                let mut edited = false;
                let mut current_hash = String::new();
                if let Some(old_hash) = &old_shipped {
                    if dest_is_file {
                        current_hash = sha256_file(&action.dest)?;
                        if &current_hash != old_hash {
                            edited = true;
                        }
                    }
                }
                if edited {
                    let st = fs::metadata(&action.dest).map_err(|e| e.to_string())?;
                    kept_files.push(FileRecord {
                        path: dest_str.clone(),
                        sha256: current_hash,
                        mode: json!(st.mode() & 0o7777),
                        uid: Some(st.uid() as i64),
                        gid: Some(st.gid() as i64),
                    });
                    let fname = action.dest.file_name().unwrap_or_default().to_string_lossy().to_string();
                    let new_path = action.dest.with_file_name(format!("{}.airp-new", fname));
                    let np_str = new_path.to_string_lossy().to_string();
                    if let Some(owner) = owners.get(&np_str) {
                        if owner != &name {
                            return Err(format!(
                                "{} is already owned by {}; refusing to overwrite",
                                np_str, owner
                            ));
                        }
                    }
                    if lexists(&new_path) && !owners.contains_key(&np_str) {
                        return Err(format!(
                            "{} exists and no package owns it; refusing to overwrite",
                            np_str
                        ));
                    }
                    refuse_symlink_parents(&new_path)?;
                    extra_actions.push(Action {
                        staged: action.staged.clone(),
                        dest: new_path,
                        mode: action.mode,
                        kind: action.kind.clone(),
                        target: None,
                        uid: action.uid,
                        gid: action.gid,
                        rel: action.rel.clone(),
                    });
                    conffile_records.push(ConffileRecord {
                        path: dest_str,
                        sha256: new_shipped,
                        new_path: Some(np_str),
                    });
                } else {
                    conffile_records.push(ConffileRecord {
                        path: dest_str,
                        sha256: new_shipped,
                        new_path: None,
                    });
                    main_actions.push(action);
                }
            } else {
                main_actions.push(action);
            }
        }
        let mut combined = main_actions;
        combined.extend(extra_actions);
        let mut new_paths: BTreeSet<String> = combined
            .iter()
            .map(|a| a.dest.to_string_lossy().to_string())
            .collect();
        for f in &kept_files {
            new_paths.insert(f.path.clone());
        }
        // Edited conffiles that the new version no longer ships stay on disk.
        if let Some(old_confs) = &old.conffiles {
            for c in old_confs {
                if new_paths.contains(&c.path) {
                    continue;
                }
                let cpath = PathBuf::from(&c.path);
                if let Ok(meta) = fs::symlink_metadata(&cpath) {
                    if meta.is_file() && !meta.file_type().is_symlink() {
                        let current = sha256_file(&cpath)?;
                        if current != c.sha256 {
                            kept_files.push(FileRecord {
                                path: c.path.clone(),
                                sha256: current,
                                mode: json!(meta.mode() & 0o7777),
                                uid: Some(meta.uid() as i64),
                                gid: Some(meta.gid() as i64),
                            });
                            conffile_records.push(c.clone());
                            new_paths.insert(c.path.clone());
                        }
                    }
                }
            }
        }
        let stale_paths: Vec<String> = old
            .package_paths()
            .into_iter()
            .filter(|path| !new_paths.contains(path))
            .collect();

        // Accounts (users/groups) planned before the record is written.
        let account_plan = plan_accounts(&meta, &p.system)?;

        let requires: BTreeMap<String, String> = meta
            .get("requires")
            .and_then(|v| v.as_object())
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let provides: Vec<String> = meta
            .get("provides")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
            .unwrap_or_default();
        let hooks: Vec<String> = meta
            .get("hooks")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
            .unwrap_or_default();
        let triggers: Vec<Value> = meta
            .get("triggers")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut record = PackageRecord {
            name: name.clone(),
            version: meta.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0").to_string(),
            release: meta.get("release").and_then(|v| v.as_i64()).unwrap_or(1),
            scope: scope.clone(),
            source: {
                let s = entry.get("source").and_then(|v| v.as_str()).unwrap_or("");
                if s.is_empty() {
                    entry.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string()
                } else {
                    s.to_string()
                }
            },
            url: url.clone(),
            source_name: entry
                .get("_source_name")
                .and_then(|v| v.as_str())
                .unwrap_or("main")
                .to_string(),
            commit: commit.clone(),
            archive_sha256: archive_digest.clone(),
            requires,
            provides,
            reason: if reason == "dependency" && old_exists { old.reason.clone() } else { reason.to_string() },
            files: Vec::new(),
            links: Vec::new(),
            conffiles: if conffile_records.is_empty() { None } else { Some(conffile_records) },
            hooks: if hooks.is_empty() { None } else { Some(hooks.clone()) },
            triggers: if triggers.is_empty() { None } else { Some(triggers.clone()) },
            users: None,
            groups: None,
            extra: Map::new(),
        };
        if let Some(plan) = &account_plan {
            if !plan.groups.is_empty() {
                record.groups = Some(plan.groups.clone());
            }
            if !plan.users.is_empty() {
                record.users = Some(plan.users.clone());
            }
        }
        for action in &combined {
            let dest_str = action.dest.to_string_lossy().to_string();
            if action.kind == "file" {
                let digest = sha256_file(&action.staged)?;
                record.files.push(FileRecord {
                    path: dest_str,
                    sha256: digest,
                    mode: json!(action.mode),
                    uid: Some(action.uid as i64),
                    gid: Some(action.gid as i64),
                });
            } else {
                record.links.push(LinkRecord {
                    path: dest_str,
                    kind: "symlink".into(),
                    target: action.target.clone().unwrap_or_default(),
                });
            }
        }
        record.files.extend(kept_files.clone());

        // Build the transaction journal.
        let mut txn_actions: Vec<Value> = Vec::new();
        for action in &combined {
            txn_actions.push(json!({
                "target": action.dest.to_string_lossy(),
                "kind": action.kind,
                "staged": if action.kind == "file" { Some(action.staged.to_string_lossy().to_string()) } else { None },
                "mode": if action.kind == "file" { Some(action.mode) } else { None },
                "uid": if action.kind == "file" { Some(action.uid) } else { None },
                "gid": if action.kind == "file" { Some(action.gid) } else { None },
                "link": action.target,
                "prune_stop": Value::Null,
            }));
        }
        for old_path in &stale_paths {
            txn_actions.push(json!({
                "target": old_path,
                "kind": "remove",
                "staged": null, "mode": null, "uid": null, "gid": null, "link": null,
                "prune_stop": old_root.to_string_lossy(),
            }));
        }
        let mut created_dirs: Vec<String> = Vec::new();
        let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
        for action in &combined {
            let mut parent = action.dest.parent().map(|x| x.to_path_buf());
            let mut missing: Vec<PathBuf> = Vec::new();
            while let Some(cur) = parent {
                if cur.exists() || cur == cur.parent().unwrap_or_else(|| Path::new("")) {
                    break;
                }
                missing.push(cur.clone());
                parent = cur.parent().map(|x| x.to_path_buf());
            }
            for d in missing.into_iter().rev() {
                let text = d.to_string_lossy().to_string();
                if seen_dirs.insert(text.clone()) {
                    created_dirs.push(text);
                }
            }
        }
        created_dirs.sort_by_key(|s| PathBuf::from(s).components().count());

        let keep = p.packages.join(&name);
        let journal_path = p.journal.clone();
        let txn_dir = p.transaction_dir.clone();
        if journal_path.exists() {
            return Err(format!(
                "An unrecovered transaction journal exists at {}",
                journal_path.display()
            ));
        }
        if txn_dir.exists() {
            let _ = fs::remove_dir_all(&txn_dir);
        }
        fs::create_dir_all(&txn_dir).map_err(|e| e.to_string())?;
        let mut journal: Option<Value> = None;
        let setup_result: Result<(), String> = (|| {
            for (i, item) in txn_actions.iter_mut().enumerate() {
                let target = PathBuf::from(item.get("target").and_then(|v| v.as_str()).unwrap_or(""));
                let backup = backup_for_transaction(&target, &txn_dir.join(format!("backup-{}", i)))?;
                item.as_object_mut().unwrap().insert("backup".into(), backup);
            }
            let mut db_backups: Vec<Value> = Vec::new();
            let mut db_targets: Vec<(&str, PathBuf)> = vec![
                ("db", p.db.clone()),
                ("manifest", p.manifest.clone()),
                ("compat_lock", p.lock.clone()),
                ("package_meta", keep.join("package.json")),
            ];
            if account_plan.is_some() {
                db_targets.push(("passwd", p.system.join("etc/passwd")));
                db_targets.push(("group", p.system.join("etc/group")));
                db_targets.push(("shadow", p.system.join("etc/shadow")));
                db_targets.push(("gshadow", p.system.join("etc/gshadow")));
                db_targets.push(("accounts", p.base.join("accounts.json")));
            }
            for (i, (label, db_path)) in db_targets.iter().enumerate() {
                if lexists(db_path) {
                    let backup_path = txn_dir.join(format!("db-backup-{}-{}", i, label));
                    fs::copy(db_path, &backup_path).map_err(|e| e.to_string())?;
                    fsync_path(&backup_path);
                    db_backups.push(json!({"path": db_path.to_string_lossy(), "backup": backup_path.to_string_lossy()}));
                } else {
                    db_backups.push(json!({"path": db_path.to_string_lossy(), "backup": null}));
                }
            }
            let journal_value = json!({
                "format": 1,
                "id": hex_encode(&random_bytes(8)),
                "pid": std::process::id(),
                "started_at": now_secs(),
                "phase": "prepared",
                "package": name,
                "actions": txn_actions,
                "created_dirs": created_dirs,
                "db_change": {
                    "file": p.db.to_string_lossy(),
                    "package": name,
                    "old_version": if old_exists { Some(old.version.clone()) } else { None },
                    "new_version": record.version,
                    "record": serde_json::to_value(&record).map_err(|e| e.to_string())?,
                },
                "db_backups": db_backups,
                "package_dir": {"path": keep.to_string_lossy(), "created": !keep.exists()},
            });
            write_json_durable(&journal_path, &journal_value)?;
            journal = Some(journal_value);
            Ok(())
        })();
        if let Err(e) = setup_result {
            if let Some(j) = &journal {
                if journal_path.exists() {
                    let _ = rollback_transaction(j, &journal_path);
                }
            } else {
                let _ = fs::remove_dir_all(&txn_dir);
            }
            return Err(e);
        }
        let journal_value = journal.unwrap();
        let execute_result: Result<(), String> = (|| {
            for d in &created_dirs {
                fs::create_dir_all(d).map_err(|e| format!("{}: {}", d, e))?;
            }
            if let Some(plan) = &account_plan {
                apply_account_plan(plan)?;
            }
            for item in txn_actions.iter() {
                let target = PathBuf::from(item.get("target").and_then(|v| v.as_str()).unwrap_or(""));
                let backup_kind = item
                    .get("backup")
                    .and_then(|b| b.get("kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("none");
                if backup_kind != "none" && lexists(&target) {
                    fs::remove_file(&target).map_err(|e| format!("{}: {}", target.display(), e))?;
                }
                match item.get("kind").and_then(|v| v.as_str()).unwrap_or("") {
                    "remove" => {
                        if lexists(&target) {
                            let _ = fs::remove_file(&target);
                        }
                        let stop = item
                            .get("prune_stop")
                            .and_then(|v| v.as_str())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| old_root.clone());
                        if let Some(parent) = target.parent() {
                            prune_empty_parents(parent, &stop);
                        }
                    }
                    "file" => {
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let staged = item.get("staged").and_then(|v| v.as_str()).unwrap_or("");
                        fs::copy(staged, &target).map_err(|e| format!("{}: {}", target.display(), e))?;
                        let uid = item.get("uid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let gid = item.get("gid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        chown(&target, uid, gid)?;
                        let mode = item.get("mode").and_then(|v| v.as_u64()).unwrap_or(0o644) as u32;
                        chmod(&target, mode)?;
                        fsync_path(&target);
                    }
                    "symlink" => {
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let link = item.get("link").and_then(|v| v.as_str()).unwrap_or("");
                        std::os::unix::fs::symlink(link, &target).map_err(|e| format!("{}: {}", target.display(), e))?;
                    }
                    other => return Err(format!("Unknown transaction action kind '{}'", other)),
                }
                if let Some(parent) = target.parent() {
                    fsync_dir(parent);
                }
            }
            let mut packages2 = packages.clone();
            packages2.insert(name.clone(), record.clone());
            save_db(&packages2)?;
            sync_compat_files(&packages2)?;
            fs::create_dir_all(&keep).map_err(|e| e.to_string())?;
            if meta_file.exists() {
                fs::copy(&meta_file, keep.join("package.json")).map_err(|e| e.to_string())?;
            }
            fsync_path(&p.db);
            fsync_path(&p.manifest);
            fsync_path(&p.lock);
            let mut committed = journal_value.clone();
            committed.as_object_mut().unwrap().insert("phase".into(), json!("committed"));
            write_json_durable(&journal_path, &committed)?;
            Ok(())
        })();
        if let Err(e) = execute_result {
            let rollback = rollback_transaction(&journal_value, &journal_path);
            return match rollback {
                Ok(()) => Err(e),
                Err(re) => Err(format!("Install of {} failed ({}) and rollback failed: {}", name, e, re)),
            };
        }
        cleanup_transaction(&journal_path, &txn_dir);
        refresh_sycoca();
        let touched: Vec<String> = txn_actions
            .iter()
            .filter_map(|a| a.get("target").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
        if let Err(e) = run_hooks(&name, &hooks, &touched) {
            eprintln!("[AirCake] WARNING: hooks failed: {}", e);
        }
        let count = combined.len();
        println!(
            "[AirCake] Installed {} {} ({} file{}, {})",
            name,
            record.version,
            count,
            if count != 1 { "s" } else { "" },
            &commit[..commit.len().min(7)]
        );
        Ok(record)
    })();
    let _ = fs::remove_dir_all(&stage);
    result
}

pub fn read_airp_meta(path: &Path) -> Result<Value, String> {
    let file = fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|_| format!("{} is not a .airp package (no package.json at its root)", path.display()))?;
    let mut f = archive
        .by_name("package.json")
        .map_err(|_| format!("{} is not a .airp package (no package.json at its root)", path.display()))?;
    let mut text = String::new();
    use std::io::Read;
    f.read_to_string(&mut text).map_err(|e| e.to_string())?;
    let raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    normalize_meta(&raw, &format!("{} package.json", path.display()))
}

pub fn install_names(
    client: &ForgeClient,
    names: &[String],
    index: &BTreeMap<String, Value>,
    force: &BTreeSet<String>,
) -> Result<(), String> {
    let installed = load_db()?;
    for entry in resolve(names, index, &installed)? {
        let ename = entry.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let reason = if names.contains(&ename) || force.contains(&ename) { "explicit" } else { "dependency" };
        install_entry(client, &entry, reason, index, 0)?;
    }
    Ok(())
}

pub fn remove_package(name_arg: &str) -> Result<(), String> {
    let p = paths();
    let mut packages = load_db()?;
    let lower = name_arg.to_lowercase();
    let last = lower.rsplit('/').next().unwrap_or("").to_string();
    let mut name = last.split('@').next().unwrap_or("").to_string();
    if !packages.contains_key(&name) {
        let suffix = format!("/{}", name);
        let found = packages
            .iter()
            .find(|(_, rec)| rec.source.split('@').next().unwrap_or("").ends_with(&suffix))
            .map(|(n, _)| n.clone());
        match found {
            Some(n) => name = n,
            None => return Err(format!("{} is not installed", name)),
        }
    }
    let record = packages.get(&name).cloned().unwrap();
    let mut provided: BTreeSet<String> = BTreeSet::new();
    provided.insert(name.clone());
    for pv in record.provides_names() {
        provided.insert(pv);
    }
    let dependents: Vec<String> = packages
        .iter()
        .filter(|(n, rec)| {
            *n != &name && rec.requires.keys().any(|k| provided.contains(k))
        })
        .map(|(n, _)| n.clone())
        .collect();
    if !dependents.is_empty() {
        return Err(format!(
            "Cannot remove {}: {} {} it",
            name,
            dependents.join(", "),
            if dependents.len() == 1 { "requires" } else { "require" }
        ));
    }
    let scope = if record.scope.is_empty() { "local".to_string() } else { record.scope.clone() };
    let install_root = if scope == "system" { p.system.clone() } else { p.install.clone() };
    let mut touched: Vec<String> = Vec::new();
    for owned in record.package_paths() {
        let dest = PathBuf::from(&owned);
        touched.push(owned.clone());
        if lexists(&dest) {
            let _ = fs::remove_file(&dest);
        }
        if let Some(parent) = dest.parent() {
            prune_empty_parents(parent, &install_root);
        }
    }
    packages.remove(&name);
    save_db(&packages)?;
    sync_compat_files(&packages)?;
    let keep = p.packages.join(&name);
    let _ = fs::remove_dir_all(&keep);
    remove_account_entries(&record);
    refresh_sycoca();
    let hooks = record.hooks.clone().unwrap_or_default();
    if let Err(e) = run_hooks(&name, &hooks, &touched) {
        eprintln!("[AirCake] WARNING: hooks failed: {}", e);
    }
    println!("[AirCake] Removed {}", name);
    Ok(())
}

pub fn verify(pkg: Option<&str>) -> Result<(), String> {
    let packages = load_db()?;
    let names: Vec<String> = match pkg {
        Some(p) => vec![p.to_lowercase()],
        None => packages.keys().cloned().collect(),
    };
    let mut bad = 0usize;
    for name in names {
        let rec = packages.get(&name).ok_or_else(|| format!("{} is not installed", name))?;
        let mut problems: Vec<String> = Vec::new();
        for f in &rec.files {
            let dest = PathBuf::from(&f.path);
            if fs::symlink_metadata(&dest).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                problems.push(format!("changed {}", f.path));
            } else if !dest.exists() {
                problems.push(format!("missing {}", f.path));
            } else {
                let st = fs::metadata(&dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
                let is_conffile = rec.conffile_for(&f.path).is_some();
                if !is_conffile {
                    let actual = sha256_file(&dest)?;
                    if actual != f.sha256 {
                        problems.push(format!("changed {}", f.path));
                    }
                }
                if let (Some(uid), Some(gid)) = (f.uid, f.gid) {
                    if st.uid() as i64 != uid || st.gid() as i64 != gid {
                        problems.push(format!("changed {} (owner)", f.path));
                    }
                }
                if let Some(want) = parse_mode(&f.mode) {
                    if st.mode() & 0o7777 != want & 0o7777 {
                        problems.push(format!("changed {} (mode)", f.path));
                    }
                }
            }
        }
        for link in &rec.links {
            let dest = PathBuf::from(&link.path);
            let is_link = fs::symlink_metadata(&dest)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            if !is_link {
                if lexists(&dest) {
                    problems.push(format!("changed {}", link.path));
                } else {
                    problems.push(format!("missing {}", link.path));
                }
            } else {
                let actual = fs::read_link(&dest)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                if actual != link.target {
                    problems.push(format!("changed {}", link.path));
                }
            }
        }
        if problems.is_empty() {
            println!("{}: ok", name);
        } else {
            println!("{}: {}", name, problems.join("; "));
            bad += 1;
        }
    }
    if bad > 0 {
        return Err(format!("{} package(s) failed verification", bad));
    }
    Ok(())
}

pub fn autoremove(dry_run: bool) -> Result<Vec<String>, String> {
    let packages = load_db()?;
    let mut needed: BTreeSet<String> = BTreeSet::new();
    for (name, rec) in &packages {
        if rec.reason == "explicit" {
            needed.insert(name.clone());
        }
        for dep in rec.requires.keys() {
            needed.insert(dep.clone());
        }
    }
    for (name, rec) in &packages {
        for pv in rec.provides_names() {
            if needed.contains(&pv) {
                needed.insert(name.clone());
            }
        }
    }
    let orphans: Vec<String> = packages
        .iter()
        .filter(|(n, rec)| rec.reason == "dependency" && !needed.contains(*n))
        .map(|(n, _)| n.clone())
        .collect();
    if orphans.is_empty() {
        println!("Nothing to autoremove.");
        return Ok(vec![]);
    }
    println!("[AirCake] Orphaned dependencies: {}", orphans.join(", "));
    if dry_run {
        println!("[AirCake] Dry run: nothing removed.");
        return Ok(orphans);
    }
    for name in &orphans {
        remove_package(name)?;
    }
    Ok(orphans)
}

#[allow(dead_code)]
fn _unused(_: fn(&Value, &str, &[u8]) -> Result<(), String>) {
    let _ = validate_symlink_target;
    let _ = db_packages_value;
    let _ = WriterLock { pid: 0, started_at: 0.0, token: String::new() };
}
