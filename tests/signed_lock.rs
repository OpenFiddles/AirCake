mod common;

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use common::*;
use serde_json::{json, Value};

fn check(failures: &mut Vec<String>, label: &str, cond: bool) {
    println!("{} {}", if cond { "ok  " } else { "FAIL" }, label);
    if !cond {
        failures.push(label.to_string());
    }
}

fn pub_key_id(path: &std::path::Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let line = text.lines().filter(|l| !l.trim().is_empty()).nth(1).unwrap_or("");
    let raw = base64::engine::general_purpose::STANDARD.decode(line.trim()).unwrap_or_default();
    if raw.len() >= 10 {
        let mut v = [0u8; 8];
        v.copy_from_slice(&raw[2..10]);
        format!("{:016X}", u64::from_le_bytes(v))
    } else {
        String::new()
    }
}

fn make_repo(root: &std::path::Path, repo: &std::path::Path, name: &str, key: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    let folder = repo.join("packages").join(name);
    fs::create_dir_all(folder.join("files/bin")).unwrap();
    fs::write(
        folder.join("package.json"),
        serde_json::to_string_pretty(&json!({
            "format": 2, "name": name, "version": "1.0.0", "arch": ["any"],
            "license": "MIT", "requires": {}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(folder.join("files/bin").join(name), "#!/bin/sh\necho hi\n").unwrap();
    let (code, out) = run_in(
        root,
        &[
            "index",
            "--root",
            repo.to_str().unwrap(),
            "--sign",
            "--key",
            key.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "index failed: {}", out);
    (
        fs::read(repo.join("index.json")).unwrap(),
        fs::read(repo.join("index.json.minisig")).unwrap(),
    )
}

#[test]
fn signed_index() {
    let mut failures: Vec<String> = Vec::new();
    let t = TempRoot::new();
    let tmp = t.path.clone();
    let root = tmp.join("root");
    fs::create_dir_all(&root).unwrap();
    let server = Server::start();
    let keys = tmp.join("keys");
    let sec1 = keys.join("one.key");
    let pub1 = keys.join("one.pub");
    let sec2 = keys.join("two.key");
    let pub2 = keys.join("two.pub");
    let (code, _) = run_in(&root, &["keygen", "--secret", sec1.to_str().unwrap(), "--public", pub1.to_str().unwrap()]);
    check(&mut failures, "signed: keygen key 1", code == 0 && sec1.is_file() && pub1.is_file());
    let (code, _) = run_in(&root, &["keygen", "--secret", sec2.to_str().unwrap(), "--public", pub2.to_str().unwrap()]);
    check(&mut failures, "signed: keygen key 2", code == 0 && sec2.is_file() && pub2.is_file());
    let key1_hex = pub_key_id(&pub1);
    let key2_hex = pub_key_id(&pub2);

    let repo = tmp.join("repo");
    let (index_bytes, sig_bytes) = make_repo(&root, &repo, "hello", &sec1);
    check(&mut failures, "signed: index --sign writes .minisig", {
        let sig_text = String::from_utf8_lossy(&sig_bytes);
        let (c, out) = run_in(
            &root,
            &[
                "index",
                "--root",
                repo.to_str().unwrap(),
                "--sign",
                "--key",
                sec1.to_str().unwrap(),
            ],
        );
        c == 0 && sig_text.lines().count() == 4 && out.contains("Signed") && out.contains(&key1_hex)
    });

    let trusted_dir = root.join("etc/aircake/trusted-keys");
    fs::create_dir_all(&trusted_dir).unwrap();
    let pub_final = trusted_dir.join("one.pub");
    fs::copy(&pub1, &pub_final).unwrap();

    let spec = format!("{}/index.json", server.url);
    server.set("/index.json", index_bytes.clone());
    server.set("/index.json.minisig", sig_bytes.clone());
    let _ = run_in(&root, &["change", &spec]);

    let (code, out) = run_in(&root, &["keys"]);
    check(&mut failures, "signed: keys lists the trusted key", code == 0
        && out.contains(&key1_hex) && out.contains(&pub_final.to_string_lossy().to_string()));
    let (code, out) = run_in(&root, &["update"]);
    check(&mut failures, "signed: valid signed index accepted", code == 0 && out.contains("1 package"));
    let (code, out) = run_in(&root, &["list"]);
    check(&mut failures, "signed: good index lists package", code == 0 && out.contains("hello"));

    // Tampered index bytes, signature left unchanged.
    let mut tampered: Value = serde_json::from_slice(&index_bytes).unwrap();
    tampered["packages"]["hello"]["version"] = json!("9.9.9");
    let tampered_bytes = (serde_json::to_string_pretty(&tampered).unwrap() + "\n").into_bytes();
    server.set("/index.json", tampered_bytes);
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: tampered index refused", code != 0
        && out.contains("source 'main'") && out.contains(&spec)
        && out.contains("bad Ed25519 signature") && !out.contains("hello"));
    server.set("/index.json", index_bytes.clone());

    // Missing signature file.
    server.remove("/index.json.minisig");
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: missing signature refused", code != 0
        && out.contains("source 'main'") && out.contains(&spec)
        && out.contains("signature is missing"));
    server.set("/index.json.minisig", sig_bytes.clone());

    // Signature made by a different key (key 2 is not trusted).
    let other_sig = sign_index_bytes_with_key(&index_bytes, &sec2);
    server.set("/index.json.minisig", other_sig.into_bytes());
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: untrusted key refused", code != 0
        && out.contains("source 'main'") && out.contains("not trusted") && out.contains(&key2_hex));
    server.set("/index.json.minisig", sig_bytes.clone());
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: good index accepted again", code == 0 && out.contains("hello"));

    // trusted_key= in /etc/aircake.conf pins the main mirror key.
    fs::remove_file(&pub_final).unwrap();
    let config = root.join("etc/aircake.conf");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, format!("index = {}\ntrusted_key = {}\n", spec, pub1.display())).unwrap();
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: config trusted_key pin accepts good index", code == 0 && out.contains("hello"));
    fs::write(&config, format!("index = {}\ntrusted_key = {}\n", spec, pub2.display())).unwrap();
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: config pin for wrong key refused", code != 0
        && out.contains("source 'main'") && out.contains("not trusted") && out.contains(&key1_hex));

    // Per-source pin: main pinned to key 1, extra source pinned to key 2.
    fs::write(&config, format!("index = {}\ntrusted_key = {}\n", spec, pub1.display())).unwrap();
    let repo2 = tmp.join("repo2");
    let (index2_bytes, sig2_bytes) = make_repo(&root, &repo2, "second", &sec2);
    let extra_spec = format!("{}/extra/index.json", server.url);
    server.set("/extra/index.json", index2_bytes);
    server.set("/extra/index.json.minisig", sig2_bytes);
    let (code, out) = run_in(
        &root,
        &[
            "source", "add", &extra_spec, "--name", "extras",
            "--trusted-key", pub2.to_str().unwrap(), "--enable",
        ],
    );
    check(&mut failures, "signed: source add --trusted-key pins key", code == 0 && out.contains("Pinned trusted key"));
    let (code, out) = run_in(&root, &["keys"]);
    check(&mut failures, "signed: keys shows the per-source pin", code == 0
        && out.contains(&key2_hex) && out.contains("source extras"));
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: per-source pins verify both indexes", code == 0
        && out.contains("hello") && out.contains("second") && out.contains("[extras]"));
    let sources_path = root.join("etc/aircake/sources.json");
    let mut sources_data: Value = serde_json::from_str(&fs::read_to_string(&sources_path).unwrap()).unwrap();
    for source in sources_data["sources"].as_array_mut().unwrap() {
        if source["name"] == "extras" {
            source["trusted_key"] = json!(pub1.to_string_lossy().to_string());
        }
    }
    fs::write(&sources_path, serde_json::to_string(&sources_data).unwrap()).unwrap();
    let (code, out) = run_in(&root, &["--refresh", "list"]);
    check(&mut failures, "signed: wrong per-source pin refused (no cache fallback)", code != 0
        && out.contains("source 'extras'") && out.contains("not trusted") && !out.contains("second"));

    if !failures.is_empty() {
        panic!("{} FAILURE(S): {}", failures.len(), failures.join(", "));
    }
    println!("all signed index tests passed");
}

fn local_airp(root: &std::path::Path, name: &str, version: &str, items: &[PItem]) -> std::path::PathBuf {
    let meta = merge_meta(name, version, &json!({}));
    let (_, bytes) = airp(items, &meta, true);
    let p = root.join(format!("{}-{}.airp", name, version));
    write_airp(&p, &bytes);
    p
}

fn write_json_file(path: &std::path::Path, v: &Value) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, serde_json::to_string_pretty(v).unwrap() + "\n").unwrap();
}

#[test]
fn lock_and_journal() {
    let mut failures: Vec<String> = Vec::new();
    let t = TempRoot::new();
    let root = t.path.clone();
    let (code, _) = run_in(&root, &["init"]);
    let lock_path = root.join("var/lib/aircake/writer.lock");
    let journal_path = root.join("var/lib/aircake/transaction.json");
    let txn_dir = root.join("var/lib/aircake/transaction");
    check(&mut failures, "lock: init releases writer lock", code == 0 && !lock_path.exists());

    let lockdemo = local_airp(&root, "lockdemo", "1.0.0", &[pfile("bin/lockdemo", "#!/bin/sh\necho lock\n")]);
    let lock_target = root.join("usr/local/bin/lockdemo");

    let mut live = Command::new("sleep").arg("30").spawn().unwrap();
    let live_pid = live.id() as i64;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    fs::write(&lock_path, format!("{{\"pid\": {}, \"started_at\": {}}}\n", live_pid, now)).unwrap();
    let (code, out) = run_in(&root, &["install", lockdemo.to_str().unwrap()]);
    check(&mut failures, "lock: live PID refuses second writer", code != 0
        && out.contains("holds the writer lock")
        && out.contains(&format!("PID {}", live_pid))
        && lock_path.exists() && !lock_target.exists());
    let _ = live.kill();
    let _ = live.wait();

    let mut dead = Command::new("true").spawn().unwrap();
    let dead_pid = dead.id() as i64;
    let _ = dead.wait();
    fs::write(&lock_path, format!("{{\"pid\": {}, \"started_at\": {}}}\n", dead_pid, now)).unwrap();
    let (code, out) = run_in(&root, &["install", lockdemo.to_str().unwrap()]);
    check(&mut failures, "lock: dead PID stale lock recovered", code == 0
        && out.contains("Recovered stale writer lock")
        && lock_target.exists() && !lock_path.exists());

    fs::write(
        &lock_path,
        format!(
            "{{\"pid\": {}, \"started_at\": {}}}\n",
            std::process::id(),
            now - 6.0 * 3600.0 - 10.0
        ),
    )
    .unwrap();
    let (code, out) = run_in(&root, &["remove", "lockdemo"]);
    check(&mut failures, "lock: old stale lock recovered", code == 0
        && out.contains("Recovered stale writer lock")
        && !lock_target.exists() && !lock_path.exists());

    // ---- interrupted transaction journal is rolled back on next run
    let jrn = local_airp(&root, "jrn", "1.0.0", &[pfile("bin/jrn", "old content\n")]);
    let (code, _) = run_in(&root, &["install", jrn.to_str().unwrap()]);
    let target = root.join("usr/local/bin/jrn");
    let db_path = root.join("var/lib/aircake/db.json");
    check(&mut failures, "journal: baseline install", code == 0
        && fs::read_to_string(&target).unwrap_or_default() == "old content\n");
    fs::create_dir_all(&txn_dir).unwrap();
    let backup_target = txn_dir.join("backup-0");
    fs::write(&backup_target, "old content\n").unwrap();
    let mut db_backups: Vec<Value> = Vec::new();
    for (i, (label, path)) in [
        ("db", db_path.clone()),
        ("manifest", root.join("var/lib/aircake/aircake.json")),
        ("compat_lock", root.join("var/lib/aircake/aircake-lock.json")),
        ("package_meta", root.join("opt/aircake/jrn/package.json")),
    ]
    .iter()
    .enumerate()
    {
        if path.exists() {
            let backup = txn_dir.join(format!("db-backup-{}-{}", i, label));
            fs::copy(path, &backup).unwrap();
            db_backups.push(json!({"path": path.to_string_lossy(), "backup": backup.to_string_lossy()}));
        } else {
            db_backups.push(json!({"path": path.to_string_lossy(), "backup": null}));
        }
    }
    fs::write(&target, "half new\n").unwrap();
    let mut db_data: Value = serde_json::from_str(&fs::read_to_string(&db_path).unwrap()).unwrap();
    db_data["packages"]["jrn"]["version"] = json!("9.9.9");
    fs::write(&db_path, serde_json::to_string_pretty(&db_data).unwrap() + "\n").unwrap();
    let journal = json!({
        "format": 1, "id": "test-rollback", "pid": std::process::id(),
        "started_at": now, "phase": "prepared", "package": "jrn",
        "actions": [{
            "target": target.to_string_lossy(), "kind": "file",
            "staged": root.join("missing-staged").to_string_lossy(), "mode": 0o755,
            "link": null, "prune_stop": null,
            "backup": {"kind": "file", "path": backup_target.to_string_lossy()},
        }],
        "created_dirs": [],
        "db_change": {"file": db_path.to_string_lossy(), "package": "jrn",
                      "old_version": "1.0.0", "new_version": "9.9.9", "record": {}},
        "db_backups": db_backups,
        "package_dir": {"path": root.join("opt/aircake/jrn").to_string_lossy(), "created": false},
    });
    write_json_file(&journal_path, &journal);
    let (code, out) = run_in(&root, &["installed"]);
    let db_after: Value = serde_json::from_str(&fs::read_to_string(&db_path).unwrap()).unwrap();
    check(&mut failures, "journal: interrupted transaction rolled back on next run", code == 0
        && out.contains("rolled back incomplete install of jrn")
        && fs::read_to_string(&target).unwrap_or_default() == "old content\n"
        && db_after["packages"]["jrn"]["version"] == "1.0.0"
        && !journal_path.exists() && !txn_dir.exists() && !lock_path.exists());

    // ---- committed journal is kept and cleaned up
    fs::create_dir_all(&txn_dir).unwrap();
    let backup_target = txn_dir.join("backup-0");
    fs::write(&backup_target, "old content\n").unwrap();
    fs::write(&target, "committed new\n").unwrap();
    let committed = json!({
        "format": 1, "id": "test-commit", "pid": std::process::id(),
        "started_at": now, "phase": "committed", "package": "jrn",
        "actions": [{
            "target": target.to_string_lossy(), "kind": "file",
            "staged": root.join("missing-staged").to_string_lossy(), "mode": 0o755,
            "link": null, "prune_stop": null,
            "backup": {"kind": "file", "path": backup_target.to_string_lossy()},
        }],
        "created_dirs": [],
        "db_change": {"file": db_path.to_string_lossy(), "package": "jrn",
                      "old_version": "1.0.0", "new_version": "9.9.9", "record": {}},
        "db_backups": [],
        "package_dir": {"path": root.join("opt/aircake/jrn").to_string_lossy(), "created": false},
    });
    write_json_file(&journal_path, &committed);
    let (code, out) = run_in(&root, &["installed"]);
    check(&mut failures, "journal: committed journal kept and cleaned up", code == 0
        && out.contains("kept committed install of jrn")
        && fs::read_to_string(&target).unwrap_or_default() == "committed new\n"
        && !journal_path.exists() && !txn_dir.exists());

    // ---- same-process failure still rolls back files and database
    let fail_v1 = local_airp(&root, "failpkg", "1.0.0", &[pfile("bin/failpkg", "v1\n")]);
    let fail_v2 = local_airp(&root, "failpkg", "2.0.0", &[pfile("bin/failpkg", "v2\n")]);
    let (code, _) = run_in(&root, &["install", fail_v1.to_str().unwrap()]);
    check(&mut failures, "rollback: baseline v1 install", code == 0);
    let keep = root.join("opt/aircake/failpkg");
    let _ = fs::remove_dir_all(&keep);
    fs::write(&keep, "blocking file\n").unwrap();
    let (code, out) = run_in(&root, &["install", fail_v2.to_str().unwrap()]);
    let fail_target = root.join("usr/local/bin/failpkg");
    let db_after: Value = serde_json::from_str(&fs::read_to_string(&db_path).unwrap()).unwrap();
    check(&mut failures, "rollback: same-process failure restores old files and db", code != 0
        && fs::read_to_string(&fail_target).unwrap_or_default() == "v1\n"
        && db_after["packages"]["failpkg"]["version"] == "1.0.0"
        && !journal_path.exists() && !txn_dir.exists() && !lock_path.exists());
    let _ = fs::remove_file(&keep);


    if !failures.is_empty() {
        panic!("{} FAILURE(S): {}", failures.len(), failures.join(", "));
    }
    println!("all lock and journal tests passed");
}
