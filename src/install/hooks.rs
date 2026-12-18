use super::*;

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

pub(crate) fn run_hooks(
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

pub(crate) fn refresh_sycoca() {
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

