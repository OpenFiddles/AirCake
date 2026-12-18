use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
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

/// Config files declared in package.json as `conffiles`. Paths are relative
/// to the package install root; a leading `/` is accepted as well.
fn declared_conffiles(meta: &Value) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let raw: Vec<Value> = match meta.get("conffiles") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::String(s)) => vec![Value::String(s.clone())],
        _ => return out,
    };
    for item in raw {
        let text = match item.as_str() {
            Some(s) => s.trim(),
            None => continue,
        };
        if text.is_empty() {
            continue;
        }
        let mut rel = PathBuf::new();
        let mut ok = true;
        for part in Path::new(text).components() {
            match part {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => rel.push(name),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !rel.as_os_str().is_empty() {
            out.insert(rel);
        }
    }
    out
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


mod accounts;
mod conffile;
mod core;
mod hooks;
mod manage;
mod transaction;

pub(crate) use accounts::{apply_account_plan, plan_accounts, remove_account_entries};
pub(crate) use conffile::{plan_actions, Action};
pub(crate) use core::{install_entry, install_names, read_airp_meta};
pub(crate) use hooks::{refresh_sycoca, run_hooks};
pub(crate) use manage::{autoremove, remove_package, verify};
pub(crate) use transaction::{
    backup_for_transaction, cleanup_transaction, recover_if_needed, recover_pending_transaction,
    rollback_transaction,
};
