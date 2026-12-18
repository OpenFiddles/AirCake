use super::*;

pub(crate) struct Action {
    pub(crate) staged: PathBuf,
    pub(crate) dest: PathBuf,
    pub(crate) mode: u32,
    pub(crate) kind: String,
    pub(crate) target: Option<String>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) rel: PathBuf,
}


pub(crate) struct ActionPlan {
    pub(crate) combined: Vec<Action>,
    pub(crate) kept_files: Vec<FileRecord>,
    pub(crate) conffile_records: Vec<ConffileRecord>,
    pub(crate) conffile_notices: Vec<String>,
    pub(crate) stale_paths: Vec<String>,
}

pub(crate) fn plan_actions(
    name: &str,
    old: &PackageRecord,
    meta: &Value,
    actions: Vec<Action>,
    owners: &BTreeMap<String, String>,
) -> Result<ActionPlan, String> {
        // Conffiles: etc/* files and files declared in package.json keep
        // edited copies and drop new ones beside them as <file>.airp-new.
        let mut main_actions: Vec<Action> = Vec::new();
        let mut extra_actions: Vec<Action> = Vec::new();
        let mut kept_files: Vec<FileRecord> = Vec::new();
        let mut conffile_records: Vec<ConffileRecord> = Vec::new();
        let mut conffile_notices: Vec<String> = Vec::new();
        let declared = declared_conffiles(&meta);
        for action in actions {
            let rel_first = action
                .rel
                .components()
                .next()
                .map(|c| c.as_os_str() == "etc")
                .unwrap_or(false);
            if action.kind == "file" && (rel_first || declared.contains(&action.rel)) {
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
                    conffile_notices.push(format!(
                        "edited conffile kept at {}; new version written to {}",
                        dest_str, np_str
                    ));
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

    Ok(ActionPlan {
        combined,
        kept_files,
        conffile_records,
        conffile_notices,
        stale_paths,
    })
}
