use super::*;

// -------------------------------------------------------------- install

fn stage_tree_hash(path: &Path) -> String {
    tree_hash_dir(path)
}

pub(crate) fn install_entry(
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

        let plan = plan_actions(&name, &old, &meta, actions, &owners)?;
        let combined = plan.combined;
        let kept_files = plan.kept_files;
        let conffile_records = plan.conffile_records;
        let conffile_notices = plan.conffile_notices;
        let stale_paths = plan.stale_paths;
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
        for notice in &conffile_notices {
            println!("[AirCake] {}", notice);
        }
        Ok(record)
    })();
    let _ = fs::remove_dir_all(&stage);
    result
}

pub(crate) fn read_airp_meta(path: &Path) -> Result<Value, String> {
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

pub(crate) fn install_names(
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

