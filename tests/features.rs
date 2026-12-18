mod common;

use std::fs;

use common::*;
use serde_json::{json, Value};

fn check(failures: &mut Vec<String>, label: &str, cond: bool) {
    println!("{} {}", if cond { "ok  " } else { "FAIL" }, label);
    if !cond {
        failures.push(label.to_string());
    }
}

fn read_db(root: &std::path::Path) -> Value {
    serde_json::from_str(&fs::read_to_string(root.join("var/lib/aircake/db.json")).unwrap()).unwrap()
}

fn publish_one(root: &std::path::Path, server: &Server, key: &KeySet, repo: &str, meta: &Value, bytes: &[u8]) {
    publish_packages(root, server, key, repo, "/index.json", &[(meta.clone(), bytes.to_vec())]);
}

#[test]
fn extensions() {
    let mut failures: Vec<String> = Vec::new();
    let t = TempRoot::new();
    let root = t.path.clone();
    let server = Server::start();
    let keys = setup_keys(&root, &server);
    let _ = run_in(&root, &["init"]);

    // ---- conffiles: edited /etc files survive, .airp-new is dropped beside them
    {
        let v1_items = vec![
            pfile("etc/app.conf", "setting=1\n"),
            pfile("etc/plain.conf", "plain=1\n"),
            pfile("usr/bin/appcfg", "#!/bin/sh\necho cfg\n"),
        ];
        let (m1, b1) = airp(&v1_items, &merge_meta("cfgapp", "1.0.0", &json!({"scope": "system"})), true);
        publish_one(&root, &server, &keys, "repo-cfg", &m1, &b1);
        let (code, out) = run_in(&root, &["--refresh", "install", "cfgapp"]);
        let etc = root.join("etc");
        check(&mut failures, "conffile: v1 installs", code == 0 && etc.join("app.conf").exists() && etc.join("plain.conf").exists());
        let _ = out;
        fs::write(etc.join("app.conf"), "setting=edited-by-admin\n").unwrap();

        let v2_items = vec![
            pfile("etc/app.conf", "setting=2\n"),
            pfile("etc/plain.conf", "plain=2\n"),
            pfile("usr/bin/appcfg", "#!/bin/sh\necho cfg2\n"),
        ];
        let (m2, b2) = airp(&v2_items, &merge_meta("cfgapp", "2.0.0", &json!({"scope": "system"})), true);
        publish_one(&root, &server, &keys, "repo-cfg", &m2, &b2);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["upgrade", "cfgapp"]);
        check(&mut failures, "conffile: edited file kept, .airp-new dropped", code == 0
            && fs::read_to_string(etc.join("app.conf")).unwrap_or_default() == "setting=edited-by-admin\n"
            && fs::read_to_string(etc.join("app.conf.airp-new")).unwrap_or_default() == "setting=2\n"
            && fs::read_to_string(etc.join("plain.conf")).unwrap_or_default() == "plain=2\n"
            && !etc.join("plain.conf.airp-new").exists()
            && out.contains("edited conffile kept") && out.contains("app.conf.airp-new"));
        let (code, out) = run_in(&root, &["verify", "cfgapp"]);
        check(&mut failures, "conffile: verify accepts edited conffile", code == 0
            && out.contains("cfgapp: ok") && out.contains("edited conffiles") && out.contains("app.conf"));
        // a second upgrade keeps the edit and refreshes the .airp-new
        let v3_items = vec![
            pfile("etc/app.conf", "setting=3\n"),
            pfile("etc/plain.conf", "plain=3\n"),
            pfile("usr/bin/appcfg", "#!/bin/sh\necho cfg3\n"),
        ];
        let (m3, b3) = airp(&v3_items, &merge_meta("cfgapp", "3.0.0", &json!({"scope": "system"})), true);
        publish_one(&root, &server, &keys, "repo-cfg", &m3, &b3);
        let _ = run_in(&root, &["update"]);
        let (code, _) = run_in(&root, &["upgrade", "cfgapp"]);
        check(&mut failures, "conffile: second upgrade refreshes .airp-new", code == 0
            && fs::read_to_string(etc.join("app.conf")).unwrap_or_default() == "setting=edited-by-admin\n"
            && fs::read_to_string(etc.join("app.conf.airp-new")).unwrap_or_default() == "setting=3\n"
            && fs::read_to_string(etc.join("plain.conf")).unwrap_or_default() == "plain=3\n");
        let rec = read_db(&root)["packages"]["cfgapp"].clone();
        let conffiles = rec["conffiles"].as_array().cloned().unwrap_or_default();
        check(&mut failures, "conffile: db records shipped hash and .airp-new path", conffiles.iter().any(|c| {
            c["path"].as_str().map(|s| s.ends_with("/etc/app.conf")).unwrap_or(false)
                && c["sha256"].as_str() == Some(sha256_hex(b"setting=3\n").as_str())
                && c["new_path"].as_str().map(|s| s.ends_with("/etc/app.conf.airp-new")).unwrap_or(false)
        }));
        let (code, out) = run_in(&root, &["remove", "cfgapp"]);
        check(&mut failures, "conffile: remove keeps edited, removes untouched, reports", code == 0
            && etc.join("app.conf").exists()
            && !etc.join("app.conf.airp-new").exists()
            && !etc.join("plain.conf").exists()
            && out.contains("Kept edited conffile") && out.contains("app.conf")
            && out.contains("Removed untouched conffile") && out.contains("plain.conf"));
    }

    // ---- conffiles: unedited file is replaced on upgrade and removed cleanly
    {
        let etc = root.join("etc");
        let v1_items = vec![
            pfile("etc/plainapp.conf", "v1\n"),
            pfile("usr/bin/plaincfg", "#!/bin/sh\necho plain\n"),
        ];
        let (m1, b1) = airp(&v1_items, &merge_meta("plaincfg", "1.0.0", &json!({"scope": "system"})), true);
        publish_one(&root, &server, &keys, "repo-plaincfg", &m1, &b1);
        let (code, _) = run_in(&root, &["--refresh", "install", "plaincfg"]);
        check(&mut failures, "conffile unedited: installs", code == 0
            && fs::read_to_string(etc.join("plainapp.conf")).unwrap_or_default() == "v1\n");

        let v2_items = vec![
            pfile("etc/plainapp.conf", "v2\n"),
            pfile("usr/bin/plaincfg", "#!/bin/sh\necho plain2\n"),
        ];
        let (m2, b2) = airp(&v2_items, &merge_meta("plaincfg", "2.0.0", &json!({"scope": "system"})), true);
        publish_one(&root, &server, &keys, "repo-plaincfg", &m2, &b2);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["upgrade", "plaincfg"]);
        check(&mut failures, "conffile unedited: upgrade writes new version without .airp-new", code == 0
            && fs::read_to_string(etc.join("plainapp.conf")).unwrap_or_default() == "v2\n"
            && !etc.join("plainapp.conf.airp-new").exists()
            && !out.contains("edited conffile kept"));
        let (code, out) = run_in(&root, &["verify", "plaincfg"]);
        check(&mut failures, "conffile unedited: verify ok without edit notice", code == 0
            && out.contains("plaincfg: ok") && !out.contains("edited conffiles"));
        let (code, out) = run_in(&root, &["remove", "plaincfg"]);
        check(&mut failures, "conffile unedited: remove deletes it and reports", code == 0
            && !etc.join("plainapp.conf").exists()
            && out.contains("Removed untouched conffile") && out.contains("plainapp.conf"));
    }

    // ---- conffiles declared in package.json, outside /etc
    {
        let decl = json!({"scope": "system", "conffiles": ["/opt/declcfg/settings.conf"]});
        let v1_items = vec![pfile("opt/declcfg/settings.conf", "mode=1\n")];
        let (m1, b1) = airp(&v1_items, &merge_meta("declcfg", "1.0.0", &decl), true);
        publish_one(&root, &server, &keys, "repo-declcfg", &m1, &b1);
        let (code, _) = run_in(&root, &["--refresh", "install", "declcfg"]);
        let conf = root.join("opt/declcfg/settings.conf");
        check(&mut failures, "conffile declared: installs and is recorded", code == 0 && conf.exists()
            && read_db(&root)["packages"]["declcfg"]["conffiles"].as_array().map(|a| a.len()).unwrap_or(0) == 1);
        fs::write(&conf, "mode=admin\n").unwrap();
        let v2_items = vec![pfile("opt/declcfg/settings.conf", "mode=2\n")];
        let (m2, b2) = airp(&v2_items, &merge_meta("declcfg", "2.0.0", &decl), true);
        publish_one(&root, &server, &keys, "repo-declcfg", &m2, &b2);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["upgrade", "declcfg"]);
        check(&mut failures, "conffile declared: edited copy kept on upgrade", code == 0
            && fs::read_to_string(&conf).unwrap_or_default() == "mode=admin\n"
            && fs::read_to_string(root.join("opt/declcfg/settings.conf.airp-new")).unwrap_or_default() == "mode=2\n"
            && out.contains("edited conffile kept"));
        let (code, out) = run_in(&root, &["remove", "declcfg"]);
        check(&mut failures, "conffile declared: remove keeps edited file", code == 0
            && conf.exists() && out.contains("Kept edited conffile"));
        let _ = fs::remove_file(&conf);
    }

    // ---- versioned provides
    {
        let (pmeta, pbytes) = airp(
            &[pfile("usr/lib/libvirt.so.2", "lib\n")],
            &merge_meta("virt-provider", "2.4.0", &json!({
                "scope": "system",
                "provides": ["virt=2.4.0", "othervirtual"]
            })),
            true,
        );
        publish_one(&root, &server, &keys, "repo-prov", &pmeta, &pbytes);
        let (cmeta, cbytes) = airp(
            &[pfile("usr/bin/consumer", "#!/bin/sh\n")],
            &merge_meta("consumer", "1.0.0", &json!({
                "scope": "system",
                "requires": {"virt": ">=2.0,<3"}
            })),
            true,
        );
        // publish both together so the resolver sees them in one index
        publish_packages(&root, &server, &keys, "repo-prov", "/index.json", &[
            (pmeta.clone(), pbytes.clone()),
            (cmeta.clone(), cbytes.clone()),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "consumer"]);
        check(&mut failures, "provides: versioned virtual dependency resolves", code == 0
            && out.contains("Installed virt-provider")
            && root.join("usr/bin/consumer").exists());
        let (code, out) = run_in(&root, &["remove", "virt-provider"]);
        check(&mut failures, "provides: removing provider refused while dependent installed", code != 0 && out.contains("consumer"));

        let (cmeta2, cbytes2) = airp(
            &[pfile("usr/bin/consumer2", "#!/bin/sh\n")],
            &merge_meta("consumer2", "1.0.0", &json!({
                "scope": "system",
                "requires": {"virt": ">=3"}
            })),
            true,
        );
        publish_packages(&root, &server, &keys, "repo-prov", "/index.json", &[
            (pmeta.clone(), pbytes.clone()),
            (cmeta2, cbytes2),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "consumer2"]);
        check(&mut failures, "provides: version range enforced against provided version", code != 0
            && out.contains("does not satisfy"));
        let _ = run_in(&root, &["remove", "consumer"]);
        let (code, _) = run_in(&root, &["remove", "virt-provider"]);
        check(&mut failures, "provides: remove after dependent gone", code == 0);
    }

    // ---- declarative hooks and triggers
    {
        let font_items = vec![pfile("usr/share/fonts/demo/demo.ttf", "font\n")];
        let (font_meta, font_bytes) = airp(
            &font_items,
            &merge_meta("fontpkg", "1.0.0", &json!({
                "scope": "system",
                "hooks": ["font-cache"],
                "triggers": ["/usr/share/fonts"]
            })),
            true,
        );
        publish_one(&root, &server, &keys, "repo-hooks", &font_meta, &font_bytes);
        let (code, out) = run_in(&root, &["--refresh", "install", "fontpkg"]);
        let log_path = root.join("var/lib/aircake/hooks.log");
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        check(&mut failures, "hooks: own hook runs once and is logged", code == 0
            && out.contains("Hook font-cache")
            && log.lines().filter(|l| l.contains("\tfont-cache\t")).count() == 1);
        let _ = run_in(&root, &["remove", "fontpkg"]);

        // another package declares a trigger on a watched path; installing a
        // package that touches that path fires the trigger action once.
        let trigger_items = vec![pfile("usr/share/watchpkg/keep.txt", "keep\n")];
        let (tmeta, tbytes) = airp(
            &trigger_items,
            &merge_meta("triggerpkg", "1.0.0", &json!({
                "scope": "system",
                "triggers": [{"path": "/usr/share/watchpkg", "action": "desktop-database"}]
            })),
            true,
        );
        let (wmeta, wbytes) = airp(
            &[pfile("usr/share/watchpkg/touched.txt", "touched\n")],
            &merge_meta("watchpkg", "1.0.0", &json!({"scope": "system"})),
            true,
        );
        publish_packages(&root, &server, &keys, "repo-hooks", "/index.json", &[
            (tmeta, tbytes), (wmeta, wbytes),
        ]);
        let _ = run_in(&root, &["--refresh", "install", "triggerpkg"]);
        let before = fs::read_to_string(&log_path).unwrap_or_default().lines().count();
        let (code, out) = run_in(&root, &["--refresh", "install", "watchpkg"]);
        let after_log = fs::read_to_string(&log_path).unwrap_or_default();
        check(&mut failures, "triggers: watched path fires installed trigger action", code == 0
            && out.contains("Hook desktop-database")
            && after_log.lines().count() > before
            && after_log.lines().last().map(|l| l.contains("\tdesktop-database\t")).unwrap_or(false));
        let _ = run_in(&root, &["remove", "watchpkg"]);
        let _ = run_in(&root, &["remove", "triggerpkg"]);
    }

    // ---- declarative users and groups
    {
        let (umeta, ubytes) = airp(
            &[pfile("usr/bin/usrdemo", "#!/bin/sh\n")],
            &merge_meta("usrdemo", "1.0.0", &json!({
                "scope": "system",
                "groups": ["appgroup"],
                "users": [{"name": "appuser", "gid": "appgroup", "home": "/var/lib/appuser"}]
            })),
            true,
        );
        publish_one(&root, &server, &keys, "repo-users", &umeta, &ubytes);
        let (code, _) = run_in(&root, &["--refresh", "install", "usrdemo"]);
        let group_txt = fs::read_to_string(root.join("etc/group")).unwrap_or_default();
        let passwd_txt = fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
        let group_line = group_txt.lines().find(|l| l.starts_with("appgroup:")).unwrap_or("").to_string();
        let passwd_line = passwd_txt.lines().find(|l| l.starts_with("appuser:")).unwrap_or("").to_string();
        let gid: i64 = group_line.split(':').nth(2).and_then(|s| s.parse().ok()).unwrap_or(-1);
        let pfields: Vec<&str> = passwd_line.split(':').collect();
        let uid: i64 = pfields.get(2).and_then(|s| s.parse().ok()).unwrap_or(-1);
        let pgid: i64 = pfields.get(3).and_then(|s| s.parse().ok()).unwrap_or(-2);
        check(&mut failures, "users/groups: declarative account created", code == 0
            && (100..=999).contains(&gid) && (100..=999).contains(&uid)
            && pgid == gid && pfields.get(5) == Some(&"/var/lib/appuser"));
        let rec = read_db(&root)["packages"]["usrdemo"].clone();
        check(&mut failures, "users/groups: allocations recorded in db", rec["users"].as_array().map(|a| a.len()).unwrap_or(0) == 1
            && rec["groups"].as_array().map(|a| a.len()).unwrap_or(0) == 1);
        let (code, _) = run_in(&root, &["remove", "usrdemo"]);
        let group_txt2 = fs::read_to_string(root.join("etc/group")).unwrap_or_default();
        let passwd_txt2 = fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
        check(&mut failures, "users/groups: remove deletes account lines", code == 0
            && !group_txt2.contains("appgroup:") && !passwd_txt2.contains("appuser:"));
        let accounts: Value = serde_json::from_str(&fs::read_to_string(root.join("var/lib/aircake/accounts.json")).unwrap_or_default()).unwrap_or(json!({}));
        check(&mut failures, "users/groups: allocations are remembered", accounts["uids"].as_array().map(|a| a.iter().any(|v| v.as_i64() == Some(uid))).unwrap_or(false)
            && accounts["gids"].as_array().map(|a| a.iter().any(|v| v.as_i64() == Some(gid))).unwrap_or(false));
        // a second package with new names gets fresh ids, never the removed ones
        let (umeta2, ubytes2) = airp(
            &[pfile("usr/bin/usrdemo2", "#!/bin/sh\n")],
            &merge_meta("usrdemo2", "1.0.0", &json!({
                "scope": "system",
                "groups": ["othergroup"],
                "users": [{"name": "otheruser", "gid": "othergroup"}]
            })),
            true,
        );
        publish_one(&root, &server, &keys, "repo-users", &umeta2, &ubytes2);
        let (code, _) = run_in(&root, &["--refresh", "install", "usrdemo2"]);
        let group_txt3 = fs::read_to_string(root.join("etc/group")).unwrap_or_default();
        let passwd_txt3 = fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
        let gid2: i64 = group_txt3.lines().find(|l| l.starts_with("othergroup:"))
            .and_then(|l| l.split(':').nth(2)).and_then(|s| s.parse().ok()).unwrap_or(-1);
        let uid2: i64 = passwd_txt3.lines().find(|l| l.starts_with("otheruser:"))
            .and_then(|l| l.split(':').nth(2)).and_then(|s| s.parse().ok()).unwrap_or(-1);
        check(&mut failures, "users/groups: removed ids are never reused", code == 0
            && gid2 != gid && uid2 != uid && gid2 >= 100 && uid2 >= 100);
        let _ = run_in(&root, &["remove", "usrdemo2"]);
    }

    // ---- index builder: shared folder + url hashes, legacy requires list
    {
        let repo = root.join("repo-index-all");
        let f = repo.join("packages/folderpkg");
        fs::create_dir_all(f.join("files/bin")).unwrap();
        fs::write(f.join("package.json"), serde_json::to_string_pretty(&json!({
            "format": 2, "name": "folderpkg", "version": "1.0.0",
            "arch": ["any"], "license": "MIT", "requires": ["libx"]
        })).unwrap()).unwrap();
        fs::write(f.join("files/bin/folderpkg"), "#!/bin/sh\n").unwrap();
        let payload = vec![pfile("bin/urlpkg", "#!/bin/sh\n")];
        let (umeta, ubytes) = airp(&payload, &merge_meta("urlpkg", "1.0.0", &json!({})), true);
        let stub = repo.join("packages/urlpkg");
        fs::create_dir_all(&stub).unwrap();
        let mut sm = umeta.as_object().unwrap().clone();
        sm.insert("url".into(), json!("https://example.org/urlpkg-1.0.0.airp"));
        sm.insert("sha256".into(), json!(sha256_hex(&ubytes)));
        sm.insert("size".into(), json!(ubytes.len()));
        fs::write(stub.join("package.json"), serde_json::to_string_pretty(&Value::Object(sm)).unwrap()).unwrap();
        let (code, _) = run_in(&root, &["index", "--root", repo.to_str().unwrap()]);
        let built: Value = serde_json::from_str(&fs::read_to_string(repo.join("index.json")).unwrap()).unwrap();
        check(&mut failures, "index builder: every entry has a sha256", code == 0
            && built["packages"].as_object().unwrap().values().all(|e| {
                e["sha256"].as_str().map(|s| s.len() == 64).unwrap_or(false)
            }));
        check(&mut failures, "index builder: folder tree hash and url file hash",
            built["packages"]["folderpkg"]["sha256"] == tree_hash_dir_test(&f).as_str()
                && built["packages"]["urlpkg"]["sha256"] == sha256_hex(&ubytes).as_str()
                && built["packages"]["folderpkg"]["requires"]["libx"] == "");

    }

    if !failures.is_empty() {
        panic!("{} FAILURE(S): {}", failures.len(), failures.join(", "));
    }
    println!("all extension tests passed");
}
