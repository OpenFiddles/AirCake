use super::*;

pub(crate) fn remove_package(name_arg: &str) -> Result<(), String> {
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
    // Conffiles: keep locally edited ones, remove untouched ones. The
    // .airp-new copies belong to the package and are removed with it.
    let mut kept_conffiles: BTreeSet<String> = BTreeSet::new();
    let mut kept_messages: Vec<String> = Vec::new();
    let mut removed_messages: Vec<String> = Vec::new();
    for c in record.conffiles.iter().flatten() {
        let dest = PathBuf::from(&c.path);
        let meta = match fs::symlink_metadata(&dest) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let current = sha256_file(&dest)?;
        if current != c.sha256 {
            kept_conffiles.insert(c.path.clone());
            kept_messages.push(format!("[AirCake] Kept edited conffile {}", c.path));
        } else {
            removed_messages.push(format!("[AirCake] Removed untouched conffile {}", c.path));
        }
    }
    let mut touched: Vec<String> = Vec::new();
    for owned in record.package_paths() {
        if kept_conffiles.contains(&owned) {
            continue;
        }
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
    for msg in removed_messages.iter().chain(kept_messages.iter()) {
        println!("{}", msg);
    }
    println!("[AirCake] Removed {}", name);
    Ok(())
}

pub(crate) fn verify(pkg: Option<&str>) -> Result<(), String> {
    let packages = load_db()?;
    let names: Vec<String> = match pkg {
        Some(p) => vec![p.to_lowercase()],
        None => packages.keys().cloned().collect(),
    };
    let mut bad = 0usize;
    for name in names {
        let rec = packages.get(&name).ok_or_else(|| format!("{} is not installed", name))?;
        let mut problems: Vec<String> = Vec::new();
        let mut edited_conffiles: Vec<String> = Vec::new();
        for f in &rec.files {
            let dest = PathBuf::from(&f.path);
            if fs::symlink_metadata(&dest).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                problems.push(format!("changed {}", f.path));
            } else if !dest.exists() {
                problems.push(format!("missing {}", f.path));
            } else {
                let st = fs::metadata(&dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
                if let Some(conf) = rec.conffile_for(&f.path) {
                    // An admin edit to a conffile is expected, not a failure.
                    let actual = sha256_file(&dest)?;
                    if actual != conf.sha256 {
                        edited_conffiles.push(f.path.clone());
                    }
                } else {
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
            if edited_conffiles.is_empty() {
                println!("{}: ok", name);
            } else {
                println!("{}: ok (edited conffiles: {})", name, edited_conffiles.join(", "));
            }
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

pub(crate) fn autoremove(dry_run: bool) -> Result<Vec<String>, String> {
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
