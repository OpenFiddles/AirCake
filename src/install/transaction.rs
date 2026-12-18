use super::*;

// ------------------------------------------------------------ transaction

pub(crate) fn backup_for_transaction(target: &Path, backup_path: &Path) -> Result<Value, String> {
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

pub(crate) fn cleanup_transaction(journal_path: &Path, txn_dir: &Path) {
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

pub(crate) fn rollback_transaction(journal: &Value, journal_path: &Path) -> Result<(), String> {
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

pub(crate) fn recover_pending_transaction() -> Result<bool, String> {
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

pub(crate) fn recover_if_needed() -> Result<(), String> {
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

