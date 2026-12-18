use super::*;

// ----------------------------------------------------------- accounts

pub(crate) struct AccountPlan {
    pub(crate) groups: Vec<Value>,
    pub(crate) users: Vec<Value>,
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

pub(crate) fn plan_accounts(meta: &Value, root: &Path) -> Result<Option<AccountPlan>, String> {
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

pub(crate) fn apply_account_plan(plan: &AccountPlan) -> Result<(), String> {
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

pub(crate) fn remove_account_entries(record: &PackageRecord) {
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

