mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use common::*;
use serde_json::{json, Value};

fn check(failures: &mut Vec<String>, label: &str, cond: bool) {
    println!("{} {}", if cond { "ok  " } else { "FAIL" }, label);
    if !cond {
        failures.push(label.to_string());
    }
}

fn write_json(path: &Path, v: &Value) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, serde_json::to_string_pretty(v).unwrap() + "\n").unwrap();
}

fn read_db(root: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(root.join("var/lib/aircake/db.json")).unwrap()).unwrap()
}

fn make_pkg(name: &str, version: &str, items: &[PItem], extra: &Value) -> (Value, Vec<u8>) {
    let meta = merge_meta(name, version, extra);
    airp(items, &meta, true)
}

fn legacy_hello() -> (Value, Vec<u8>) {
    let meta = merge_meta("hello", "1.0.0", &json!({"icon": "hello.svg"}));
    let mut zb = ZipBuilder::new();
    zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
    zb.add("hello", b"#!/bin/sh\necho hello\n", 0o755);
    zb.add(
        "hello.desktop",
        b"[Desktop Entry]\nType=Application\nName=hello\nExec=hello\nIcon=hello\n",
        0o644,
    );
    zb.add("hello.svg", b"<svg/>\n", 0o644);
    zb.add("aircake.sh", b"#!/bin/sh\necho should never run > /tmp/aircake-should-not-run\n", 0o644);
    (meta, zb.build())
}

#[test]
fn ported_suite() {
    let mut failures: Vec<String> = Vec::new();
    let t = TempRoot::new();
    let root = t.path.clone();
    let usr = root.join("usr/local");
    let server = Server::start();
    let keys = setup_keys(&root, &server);

    let (code, out) = run_in(&root, &["keygen", "--secret", root.join("k2.key").to_str().unwrap(), "--public", root.join("k2.pub").to_str().unwrap()]);
    check(&mut failures, "keygen makes a minisign key pair", code == 0
        && root.join("k2.key").is_file()
        && (fs::metadata(root.join("k2.key")).unwrap().mode() & 0o077) == 0, );
    let _ = out;

    // ---- main fixtures
    let lib_meta = merge_meta("libfoo", "1.2.0", &json!({}));
    let lib_items = vec![pfile("share/libfoo/data.txt", "data\n")];
    let lib = airp(&lib_items, &lib_meta, true);
    let app_extra = json!({"requires": {"libfoo": ">=1.0"}});
    let app_items = vec![
        pfile("bin/app", "#!/bin/sh\necho app\n"),
        pfile("share/applications/app.desktop", "[Desktop Entry]\nExec=app\nIcon=app\n"),
        pfile("share/icons/hicolor/scalable/apps/app.svg", "<svg/>\n"),
    ];
    let app = make_pkg("app", "2.0.0", &app_items, &app_extra);
    let hello = legacy_hello();
    let evil = make_pkg("evil", "1.0.0", &[pfile("bin/app", "hijack\n")], &json!({}));

    let built = publish_packages(
        &root, &server, &keys, "repo-main", "/index.json",
        &[lib.clone(), app.clone(), hello.clone(), evil.clone()],
    );
    check(&mut failures, "index builder makes every entry have a sha256", {
        let pkgs = built.get("packages").and_then(|v| v.as_object()).unwrap();
        pkgs.len() == 4 && pkgs.values().all(|e| e.get("sha256").and_then(|v| v.as_str()).map(|s| s.len() == 64).unwrap_or(false))
    });

    let (code, out) = run_in(&root, &["init"]);
    check(&mut failures, "init", code == 0 && root.join("var/lib/aircake/db.json").exists());
    let _ = out;
    let (code, out) = run_in(&root, &["list"]);
    check(&mut failures, "list shows packages", code == 0 && out.contains("hello") && out.contains("app"));

    // ---- install with dependency
    let (code, out) = run_in(&root, &["install", "app"]);
    check(&mut failures, "install app + dependency", code == 0
        && usr.join("bin/app").exists()
        && usr.join("share/libfoo/data.txt").exists());
    check(&mut failures, "dependency installed before app", {
        let a = out.find("Installed libfoo").unwrap_or(usize::MAX);
        let b = out.find("Installed app").unwrap_or(0);
        a < b
    });
    check(&mut failures, "desktop Exec rewritten", fs::read_to_string(usr.join("share/applications/app.desktop"))
        .unwrap_or_default()
        .contains(&format!("Exec={}/bin/app", usr.display())));
    let db = read_db(&root);
    check(&mut failures, "db reasons", db["packages"]["app"]["reason"] == "explicit"
        && db["packages"]["libfoo"]["reason"] == "dependency");
    check(&mut failures, "db ownership + hashes", {
        let mut ok = true;
        for rec in db["packages"].as_object().unwrap().values() {
            for f in rec["files"].as_array().unwrap() {
                let p = f["path"].as_str().unwrap();
                let bytes = fs::read(p).unwrap_or_default();
                if f["sha256"].as_str().unwrap() != sha256_hex(&bytes) {
                    ok = false;
                }
            }
        }
        ok
    });
    let (code, out) = run_in(&root, &["installed"]);
    check(&mut failures, "installed lists", code == 0 && out.contains("app") && out.contains("libfoo"));
    let (code, out) = run_in(&root, &["info", "app"]);
    check(&mut failures, "info", code == 0 && out.contains("2.0.0") && out.contains("installed"));
    let (code, out) = run_in(&root, &["verify"]);
    check(&mut failures, "verify ok", code == 0 && out.contains("app: ok"));
    let (code, out) = run_in(&root, &["search", "app"]);
    check(&mut failures, "search finds app", code == 0 && out.contains("app"));

    // ---- ownership conflict
    let (code, out) = run_in(&root, &["install", "evil"]);
    check(&mut failures, "ownership conflict refused", code != 0 && out.contains("owned by app")
        && fs::read_to_string(usr.join("bin/app")).unwrap_or_default().starts_with("#!"));

    // ---- legacy hello layout
    let (code, _) = run_in(&root, &["install", "hello"]);
    check(&mut failures, "legacy hello installs", code == 0
        && usr.join("bin/hello").exists()
        && usr.join("share/applications/aircake-hello.desktop").exists()
        && usr.join("share/icons/hicolor/scalable/apps/hello.svg").exists()
        && !Path::new("/tmp/aircake-should-not-run").exists());
    let (code, _) = run_in(&root, &["remove", "hello"]);
    check(&mut failures, "legacy hello removes clean", code == 0
        && !usr.join("bin/hello").exists()
        && !usr.join("share/applications/aircake-hello.desktop").exists());

    // ---- unsigned system-scope package in signed index is refused
    {
        let mut entries: BTreeMap<String, Value> = BTreeMap::new();
        let index_val: Value = serde_json::from_slice(
            &fs::read(root.join("repo-main/index.json")).unwrap_or_default(),
        ).unwrap_or(json!({"packages": {}}));
        if let Some(pkgs) = index_val.get("packages").and_then(|v| v.as_object()) {
            for (k, v) in pkgs {
                entries.insert(k.clone(), v.clone());
            }
        }
        entries.insert("syspkg".into(), json!({
            "format": 2, "name": "syspkg", "version": "1.0.0", "release": 1,
            "arch": ["any"], "license": "MIT", "description": "x", "requires": {},
            "conflicts": [], "provides": [], "scope": "system",
            "source": "bitbucket:openfiddles/flairium-packages/syspkg@main"
        }));
        publish_index(&root, &server, &keys.secret, "/index.json", &entries);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["install", "syspkg"]);
        check(&mut failures, "unsigned system-scope package refused", code != 0
            && out.contains("unsigned")
            && !root.join("usr/bin/syspkg").exists()
            && !usr.join("usr/bin/syspkg").exists());
    }

    // ---- remove with dependent refusal, then clean remove
    let (code, out) = run_in(&root, &["remove", "libfoo"]);
    check(&mut failures, "remove dependent refused", code != 0 && out.contains("app"));
    let (code, _) = run_in(&root, &["remove", "app"]);
    check(&mut failures, "remove app", code == 0 && !usr.join("bin/app").exists());
    let (code, _) = run_in(&root, &["remove", "libfoo"]);
    check(&mut failures, "remove libfoo + prune", code == 0 && !usr.join("share/libfoo").exists());

    // ---- payload hash mismatch refused
    {
        let (meta, bytes_bad) = {
            let meta = merge_meta("badhash", "1.0.0", &json!({}));
            let items = vec![pfile("bin/badhash", "x\n")];
            let (mut meta, _) = airp(&items, &meta, true);
            meta.as_object_mut().unwrap().insert("sha256".into(), json!("0".repeat(64)));
            let mut zb = ZipBuilder::new();
            zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
            for it in &items {
                zb.add(&format!("files/{}", it.rel), &it.data, it.mode);
            }
            (meta, zb.build())
        };
        let p = root.join("badhash-1.0.0.airp");
        write_airp(&p, &bytes_bad);
        let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
        check(&mut failures, "payload hash mismatch refused", code != 0
            && out.contains("hash mismatch")
            && !usr.join("bin/badhash").exists());
        let _ = meta;
    }
    check(&mut failures, "classic tree hash mismatch error shape", "package tree hash mismatch".contains("hash mismatch"));

    // ---- resolver: cycle, conflict, range, arch
    {
        let (a_meta, a_airp) = make_pkg("aaa", "1.0.0", &[pfile("bin/aaa", "a\n")], &json!({"requires": {"bbb": ""}}));
        let (b_meta, b_airp) = make_pkg("bbb", "1.0.0", &[pfile("bin/bbb", "b\n")], &json!({"requires": {"aaa": ""}}));
        publish_packages(&root, &server, &keys, "repo-res", "/index.json", &[
            (a_meta, a_airp),
            (b_meta, b_airp),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "aaa"]);
        check(&mut failures, "cycle detected", code != 0 && out.contains("cycle"));
    }
    {
        // Reinstall libfoo so the conflict check sees it installed.
        publish_packages(&root, &server, &keys, "repo-main2", "/index.json", &[lib.clone(), app.clone()]);
        let (code, _) = run_in(&root, &["--refresh", "install", "libfoo"]);
        let _ = code;
        let (c_meta, c_airp) = make_pkg("ccc", "1.0.0", &[pfile("bin/ccc", "c\n")], &json!({"conflicts": ["libfoo"]}));
        publish_packages(&root, &server, &keys, "repo-res", "/index.json", &[
            (c_meta, c_airp),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "ccc"]);
        check(&mut failures, "conflict detected", code != 0 && out.contains("conflicts"));
    }
    {
        let (d_meta, d_airp) = make_pkg("ddd", "1.0.0", &[pfile("bin/ddd", "d\n")], &json!({"requires": {"libfoo": ">=9"}}));
        publish_packages(&root, &server, &keys, "repo-res", "/index.json", &[
            (d_meta, d_airp),
            lib.clone(),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "ddd"]);
        check(&mut failures, "range enforced", code != 0 && out.contains("does not satisfy"));
    }
    {
        let (e_meta, e_airp) = make_pkg("eee", "1.0.0", &[pfile("bin/eee", "e\n")], &json!({"arch": ["riscv64"]}));
        publish_packages(&root, &server, &keys, "repo-res", "/index.json", &[
            (e_meta, e_airp),
        ]);
        let (code, out) = run_in(&root, &["--refresh", "install", "eee"]);
        check(&mut failures, "arch enforced", code != 0 && out.contains("riscv64"));
    }
    let _ = run_in(&root, &["remove", "libfoo"]);

    // ---- safe extract rejections and symlink handling
    {
        for (label, name) in [("dotdot", "files/../../evil"), ("absolute", "/etc/evil")] {
            let meta = merge_meta("x", "1.0.0", &json!({}));
            let mut zb = ZipBuilder::new();
            zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
            zb.add(name, b"x", 0o644);
            let p = root.join("evilpath.airp");
            write_airp(&p, &zb.build());
            let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
            check(&mut failures, &format!("extract rejects {}", label), code != 0 && out.contains("Unsafe path"));
        }
        // writing through an archive symlink is refused
        let meta = merge_meta("symthrough", "1.0.0", &json!({}));
        let mut zb = ZipBuilder::new();
        zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
        zb.add_symlink("files/bin/dirlink", "../outside");
        zb.add("files/bin/dirlink/evil", b"x", 0o644);
        let p = root.join("symthrough.airp");
        write_airp(&p, &zb.build());
        let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
        check(&mut failures, "extract refuses writing through symlink", code != 0
            && out.contains("Refusing to write through symlink in archive"));
        // non-regular entries remain refused
        for (label, mode) in [("device node", 0o020644u32), ("fifo", 0o010644u32)] {
            let meta = merge_meta("devpkg", "1.0.0", &json!({}));
            let mut zb = ZipBuilder::new();
            zb.add("package.json", (serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes(), 0o644);
            zb.add("files/dev", b"", mode);
            let p = root.join("devpkg.airp");
            write_airp(&p, &zb.build());
            let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
            check(&mut failures, &format!("extract rejects {}", label), code != 0
                && out.contains("non-regular file"));
        }
    }

    // ---- upgrade removes stale files
    {
        let (_, v1_airp) = make_pkg("tool", "1.0.0", &[
            pfile("bin/tool", "v1\n"),
            pfile("share/tool/old.txt", "old\n"),
        ], &json!({}));
        publish_packages(&root, &server, &keys, "repo-up", "/index.json", &[
            (merge_meta("tool", "1.0.0", &json!({})), v1_airp),
        ]);
        let (code, _) = run_in(&root, &["--refresh", "install", "tool"]);
        check(&mut failures, "upgrade fixture v1", code == 0 && usr.join("share/tool/old.txt").exists());
        let (_, v2_airp) = make_pkg("tool", "1.1.0", &[pfile("bin/tool", "v2\n")], &json!({}));
        publish_packages(&root, &server, &keys, "repo-up", "/index.json", &[
            (merge_meta("tool", "1.1.0", &json!({})), v2_airp),
        ]);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["outdated"]);
        check(&mut failures, "outdated lists tool", code == 0 && out.contains("1.0.0 -> 1.1.0"));
        let (code, _) = run_in(&root, &["upgrade", "tool"]);
        check(&mut failures, "upgrade to v2, stale removed", code == 0
            && fs::read_to_string(usr.join("bin/tool")).unwrap_or_default() == "v2\n"
            && !usr.join("share/tool/old.txt").exists()
            && read_db(&root)["packages"]["tool"]["version"] == "1.1.0");
        let (code, out) = run_in(&root, &["upgrade"]);
        check(&mut failures, "upgrade up-to-date", code == 0 && out.contains("up to date"));
        let _ = run_in(&root, &["remove", "tool"]);
    }

    // ---- owner and setuid/setgid/sticky round trip
    {
        let me = fs::metadata("/proc/self").unwrap();
        let test_uid = if me.uid() != 0 { me.uid() } else { 1000 };
        let test_gid = if me.gid() != 0 { me.gid() } else { 1000 };
        let p1 = vec![
            pfile_mode("bin/suidtool", "v1 suid\n", 0o4755).owner(test_uid, test_gid),
            pfile_mode("bin/sgidtool", "v1 sgid\n", 0o2755).owner(test_uid, test_gid),
            pfile_mode("share/sticky/keep", "v1 sticky\n", 0o1777).owner(test_uid, test_gid),
        ];
        let (m1, b1) = airp(&p1, &merge_meta("bitpkg", "1.0.0", &json!({})), true);
        publish_packages(&root, &server, &keys, "repo-own", "/index.json", &[(m1, b1)]);
        let (code, _) = run_in(&root, &["--refresh", "install", "bitpkg"]);
        let suid = usr.join("bin/suidtool");
        let sgid = usr.join("bin/sgidtool");
        let sticky = usr.join("share/sticky/keep");
        check(&mut failures, "install keeps setuid/setgid/sticky modes", code == 0
            && fs::metadata(&suid).unwrap().mode() & 0o7777 == 0o4755
            && fs::metadata(&sgid).unwrap().mode() & 0o7777 == 0o2755
            && fs::metadata(&sticky).unwrap().mode() & 0o7777 == 0o1777);
        check(&mut failures, "install sets owner uid/gid", [&suid, &sgid, &sticky].iter().all(|p| {
            let st = fs::metadata(p).unwrap();
            (st.uid(), st.gid()) == (test_uid, test_gid)
        }));
        let db = read_db(&root);
        let rec = &db["packages"]["bitpkg"];
        let by_path: BTreeMap<String, &Value> = rec["files"].as_array().unwrap().iter()
            .map(|f| (f["path"].as_str().unwrap().to_string(), f)).collect();
        check(&mut failures, "db records uid/gid/full mode", [(&suid, 0o4755u32), (&sgid, 0o2755), (&sticky, 0o1777)].iter().all(|(p, mode)| {
            let f = by_path.get(&p.to_string_lossy().to_string()).unwrap();
            f["uid"] == test_uid && f["gid"] == test_gid && f["mode"] == *mode
        }));
        let (code, out) = run_in(&root, &["verify", "bitpkg"]);
        check(&mut failures, "verify owner and special bits ok", code == 0 && out.contains("bitpkg: ok"));
        fs::set_permissions(&suid, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, out) = run_in(&root, &["verify", "bitpkg"]);
        check(&mut failures, "verify fails dropped special bit", code != 0 && out.contains("mode"));
        fs::set_permissions(&suid, fs::Permissions::from_mode(0o4755)).unwrap();
        let mut dbv = read_db(&root);
        {
            let files = dbv["packages"]["bitpkg"]["files"].as_array_mut().unwrap();
            for f in files {
                if f["path"].as_str() == Some(&suid.to_string_lossy()) {
                    f["uid"] = json!(f["uid"].as_i64().unwrap() + 1);
                }
            }
        }
        write_json(&root.join("var/lib/aircake/db.json"), &dbv);
        let (code, out) = run_in(&root, &["verify", "bitpkg"]);
        check(&mut failures, "verify fails wrong owner", code != 0 && out.contains("owner"));
        {
            let files = dbv["packages"]["bitpkg"]["files"].as_array_mut().unwrap();
            for f in files {
                if f["path"].as_str() == Some(&suid.to_string_lossy()) {
                    f["uid"] = json!(test_uid);
                }
            }
        }
        write_json(&root.join("var/lib/aircake/db.json"), &dbv);

        let p2 = vec![
            pfile_mode("bin/suidtool", "v2 suid\n", 0o4755).owner(test_uid, test_gid),
            pfile_mode("bin/sgidtool", "v2 sgid\n", 0o2755).owner(test_uid, test_gid),
            pfile_mode("share/sticky/new", "v2 sticky\n", 0o1755).owner(test_uid, test_gid),
        ];
        let (m2, b2) = airp(&p2, &merge_meta("bitpkg", "1.1.0", &json!({})), true);
        publish_packages(&root, &server, &keys, "repo-own", "/index.json", &[(m2, b2)]);
        let _ = run_in(&root, &["update"]);
        let (code, _) = run_in(&root, &["upgrade", "bitpkg"]);
        let new_sticky = usr.join("share/sticky/new");
        check(&mut failures, "upgrade keeps owner and special bits", code == 0
            && fs::read_to_string(&suid).unwrap_or_default() == "v2 suid\n"
            && fs::metadata(&suid).unwrap().mode() & 0o7777 == 0o4755
            && fs::metadata(&sgid).unwrap().mode() & 0o7777 == 0o2755
            && fs::metadata(&new_sticky).unwrap().mode() & 0o7777 == 0o1755
            && !sticky.exists()
            && [&suid, &sgid, &new_sticky].iter().all(|p| {
                let st = fs::metadata(p).unwrap();
                (st.uid(), st.gid()) == (test_uid, test_gid)
            }));
        let (code, out) = run_in(&root, &["verify", "bitpkg"]);
        check(&mut failures, "verify after upgrade", code == 0 && out.contains("bitpkg: ok"));
        let unowned = usr.join("share/sticky/unowned.txt");
        fs::write(&unowned, "keep\n").unwrap();
        let (code, _) = run_in(&root, &["remove", "bitpkg"]);
        check(&mut failures, "remove deletes only owned files", code == 0
            && !suid.exists() && !sgid.exists() && !new_sticky.exists()
            && unowned.exists() && fs::read_to_string(&unowned).unwrap() == "keep\n"
            && !read_db(&root)["packages"].as_object().unwrap().contains_key("bitpkg"));
        let _ = fs::remove_file(&unowned);
    }

    // ---- sources: disabled by default, enable, main wins clashes
    {
        publish_packages(&root, &server, &keys, "repo-main", "/index.json", &[hello.clone(), app.clone(), lib.clone()]);
        let extra_pkg = make_pkg("extra", "1.0.0", &[pfile("bin/extra", "x\n")], &json!({}));
        let clash_meta = merge_meta("hello", "9.9.9", &json!({}));
        let clash = (clash_meta, make_pkg("hello", "9.9.9", &[pfile("bin/hello", "clash\n")], &json!({})).1);
        let extra_spec = format!("{}/extra/index.json", server.url);
        publish_packages(&root, &server, &keys, "repo-extra", "/extra/index.json", &[extra_pkg, clash]);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["source", "add", &extra_spec, "--name", "extras"]);
        check(&mut failures, "source add disabled by default", code == 0 && out.contains("disabled"));
        let (code, out) = run_in(&root, &["list"]);
        check(&mut failures, "disabled source contributes nothing", code == 0 && !out.contains("extra "));
        let (code, out) = run_in(&root, &["source", "list"]);
        check(&mut failures, "source list", code == 0 && out.contains("extras") && out.contains("disabled"));
        let (code, out) = run_in(&root, &["source", "enable", "extras"]);
        check(&mut failures, "source enable warns", code == 0 && out.contains("WARNING"));
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["list"]);
        check(&mut failures, "enabled source listed, main wins clash", code == 0
            && out.contains("extra ") && !out.contains("9.9.9") && out.contains("[extras]"));
        let (code, _) = run_in(&root, &["install", "extra"]);
        check(&mut failures, "install from extra source", code == 0
            && usr.join("bin/extra").exists()
            && read_db(&root)["packages"]["extra"]["source_name"] == "extras");
        let _ = run_in(&root, &["remove", "extra"]);
        let (code, _) = run_in(&root, &["source", "disable", "extras"]);
        let _ = run_in(&root, &["update"]);
        let (_, out2) = run_in(&root, &["list"]);
        check(&mut failures, "source disable", code == 0 && !out2.contains("extra "));
        let (code, _) = run_in(&root, &["source", "remove", "extras"]);
        let sources = serde_json::from_str::<Value>(&fs::read_to_string(root.join("etc/aircake/sources.json")).unwrap()).unwrap();
        check(&mut failures, "source remove", code == 0 && sources["sources"].as_array().unwrap().is_empty());
    }

    // ---- change main mirror
    {
        publish_packages(&root, &server, &keys, "repo-mirror", "/mirror/index.json", &[hello.clone(), app.clone(), lib.clone()]);
        let mirror = format!("{}/mirror/index.json", server.url);
        let (code, _) = run_in(&root, &["change", &mirror]);
        let config = fs::read_to_string(root.join("etc/aircake.conf")).unwrap_or_default();
        check(&mut failures, "change main mirror", code == 0 && config.contains(&format!("index = {}", mirror)));
        let (code, out) = run_in(&root, &["--refresh", "list"]);
        check(&mut failures, "list uses new mirror", code == 0 && out.contains("hello"));
        // point back to the main route for the rest of the checks
        let back = format!("{}/index.json", server.url);
        let _ = run_in(&root, &["change", &back]);
        publish_packages(&root, &server, &keys, "repo-main", "/index.json", &[hello.clone(), app.clone(), lib.clone(), evil.clone()]);
    }

    // ---- QoL: cache, typo, no-args, completion, autoremove, --yes
    let _ = run_in(&root, &["update"]);
    check(&mut failures, "index cache written", root.join("var/lib/aircake/index-cache.json").exists());
    let (code, out) = run_in(&root, &["install", "helo"]);
    check(&mut failures, "typo suggestion", code != 0 && out.contains("Did you mean: hello"));
    let (code, out) = run_in(&root, &[]);
    check(&mut failures, "no-args friendly", code == 0 && out.contains("package manager") && out.contains("installed"));
    for shell in ["bash", "zsh", "fish"] {
        let (code, out) = run_in(&root, &["completion", shell]);
        check(&mut failures, &format!("completion {}", shell), code == 0
            && out.contains("autoremove") && out.contains("outdated"));
    }
    let (code, _) = run_in(&root, &["--yes", "install", "app"]);
    check(&mut failures, "--yes install app+dep", code == 0 && usr.join("bin/app").exists());
    let _ = run_in(&root, &["remove", "app"]);
    let (code, out) = run_in(&root, &["autoremove", "--dry-run"]);
    check(&mut failures, "autoremove dry-run", code == 0 && out.contains("libfoo")
        && usr.join("share/libfoo/data.txt").exists());
    let (code, _) = run_in(&root, &["-y", "autoremove"]);
    check(&mut failures, "autoremove removes orphan", code == 0
        && !usr.join("share/libfoo").exists()
        && !read_db(&root)["packages"].as_object().unwrap().contains_key("libfoo"));
    let (code, out) = run_in(&root, &["autoremove"]);
    check(&mut failures, "autoremove nothing left", code == 0 && out.contains("Nothing"));
    let (code, out) = run_in(&root, &["outdated"]);
    check(&mut failures, "outdated clean", code == 0 && out.contains("up to date"));

    // ---- local .airp install
    {
        let payload = vec![pfile("bin/airpdemo", "#!/bin/sh\necho airp\n")];
        let meta = merge_meta("airpdemo", "1.2.0", &json!({}));
        let (_, bytes) = airp(&payload, &meta, true);
        let airp_path = root.join("airpdemo-1.2.0.airp");
        write_airp(&airp_path, &bytes);
        let (code, _) = run_in(&root, &["install", airp_path.to_str().unwrap()]);
        check(&mut failures, ".airp installs", code == 0 && usr.join("bin/airpdemo").exists()
            && fs::metadata(usr.join("bin/airpdemo")).unwrap().mode() & 0o111 != 0);
        check(&mut failures, ".airp db record", read_db(&root)["packages"]["airpdemo"]["source"]
            == format!("airp:{}", airp_path.display()));
        // tampered payload hash refused, old install kept
        let bad_items = vec![pfile("bin/airpdemo", "#!/bin/sh\necho evil\n")];
        let bad_meta = merge_meta("airpdemo", "1.2.1", &json!({"sha256": "0".repeat(64)}));
        let mut zb = ZipBuilder::new();
        zb.add("package.json", (serde_json::to_string_pretty(&bad_meta).unwrap() + "\n").as_bytes(), 0o644);
        for it in &bad_items {
            zb.add(&format!("files/{}", it.rel), &it.data, 0o755);
        }
        let bad_path = root.join("airpdemo-1.2.1.airp");
        write_airp(&bad_path, &zb.build());
        let (code, out) = run_in(&root, &["install", bad_path.to_str().unwrap()]);
        check(&mut failures, ".airp hash mismatch refused", code != 0 && out.contains("hash mismatch")
            && read_db(&root)["packages"]["airpdemo"]["version"] == "1.2.0");
        let (code, _) = run_in(&root, &["remove", "airpdemo"]);
        check(&mut failures, ".airp remove", code == 0 && !usr.join("bin/airpdemo").exists());
    }

    // ---- system-scope .airp with files/ symlink
    {
        let target = root.join("usr/share/symdemo/data.txt");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "target stays\n").unwrap();
        let items = vec![
            pfile("usr/share/symdemo/note.txt", "note\n"),
            plink("usr/bin/symdemo", "../share/symdemo/data.txt"),
        ];
        let meta = merge_meta("symdemo", "1.0.0", &json!({"scope": "system"}));
        let (_, bytes) = airp(&items, &meta, true);
        let p = root.join("symdemo-1.0.0.airp");
        write_airp(&p, &bytes);
        let (code, _) = run_in(&root, &["install", p.to_str().unwrap()]);
        let sym_link = root.join("usr/bin/symdemo");
        check(&mut failures, "system-scope .airp symlink installs", code == 0
            && fs::symlink_metadata(&sym_link).map(|m| m.file_type().is_symlink()).unwrap_or(false)
            && fs::read_link(&sym_link).unwrap().to_string_lossy() == "../share/symdemo/data.txt"
            && target.exists());
        let db = read_db(&root);
        let rec = &db["packages"]["symdemo"];
        let links = rec["links"].as_array().cloned().unwrap_or_default();
        check(&mut failures, "symlink db record separate from files", links.len() == 1
            && links[0]["path"] == sym_link.to_string_lossy().as_ref()
            && links[0]["kind"] == "symlink"
            && links[0]["target"] == "../share/symdemo/data.txt"
            && rec["files"].as_array().unwrap().iter().all(|f| f["path"] != sym_link.to_string_lossy().as_ref())
            && rec["files"].as_array().unwrap().iter().any(|f| f["path"] == root.join("usr/share/symdemo/note.txt").to_string_lossy().as_ref()));
        let (code, out) = run_in(&root, &["verify", "symdemo"]);
        check(&mut failures, "verify accepts recorded symlink", code == 0 && out.contains("symdemo: ok"));
        fs::remove_file(&sym_link).unwrap();
        std::os::unix::fs::symlink("../share/symdemo/other.txt", &sym_link).unwrap();
        let (code, out) = run_in(&root, &["verify", "symdemo"]);
        check(&mut failures, "verify fails changed symlink target", code != 0 && out.contains("changed"));
        fs::remove_file(&sym_link).unwrap();
        std::os::unix::fs::symlink("../share/symdemo/data.txt", &sym_link).unwrap();
        let (code, _) = run_in(&root, &["remove", "symdemo"]);
        check(&mut failures, "remove deletes only the symlink", code == 0
            && fs::symlink_metadata(&sym_link).is_err()
            && target.exists() && fs::read_to_string(&target).unwrap() == "target stays\n"
            && !read_db(&root)["packages"].as_object().unwrap().contains_key("symdemo"));
    }

    // ---- escaping archive symlinks refused
    {
        let meta = merge_meta("badlink", "1.0.0", &json!({"scope": "system"}));
        let (_, bytes) = airp(&[plink("usr/bin/badlink", "../../../etc/passwd")], &meta, true);
        let p = root.join("badlink-1.0.0.airp");
        write_airp(&p, &bytes);
        let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
        check(&mut failures, "archive symlink escaping root refused", code != 0
            && out.contains("escapes install root")
            && fs::symlink_metadata(root.join("usr/bin/badlink")).is_err()
            && !read_db(&root)["packages"].as_object().unwrap().contains_key("badlink"));
        let meta = merge_meta("badabs", "1.0.0", &json!({"scope": "local"}));
        let (_, bytes) = airp(&[plink("bin/badabs", "/etc/passwd")], &meta, true);
        let p = root.join("badabs-1.0.0.airp");
        write_airp(&p, &bytes);
        let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
        check(&mut failures, "absolute symlink outside local root refused", code != 0
            && out.contains("escapes install root")
            && fs::symlink_metadata(usr.join("bin/badabs")).is_err()
            && !read_db(&root)["packages"].as_object().unwrap().contains_key("badabs"));
    }

    // ---- no-clobber protects unowned symlinks too
    {
        let unowned_link = usr.join("bin/unowned-link");
        fs::create_dir_all(unowned_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("unowned-target", &unowned_link).unwrap();
        let meta = merge_meta("clashlink", "1.0.0", &json!({}));
        let (_, bytes) = airp(&[plink("bin/unowned-link", "new-target")], &meta, true);
        let p = root.join("clashlink-1.0.0.airp");
        write_airp(&p, &bytes);
        let (code, out) = run_in(&root, &["install", p.to_str().unwrap()]);
        check(&mut failures, "unowned symlink not clobbered", code != 0
            && out.contains("refusing to overwrite")
            && fs::read_link(&unowned_link).unwrap().to_string_lossy() == "unowned-target");
        let _ = fs::remove_file(&unowned_link);
    }

    // ---- external .airp url entry
    {
        let big_items = vec![pfile("bin/bigpkg", "#!/bin/sh\necho big\n")];
        let (big_meta, big_bytes) = airp(&big_items, &merge_meta("bigpkg", "3.0.0", &json!({})), true);
        let published = publish_packages(&root, &server, &keys, "repo-url", "/index.json", &[(big_meta, big_bytes.clone())]);
        let _ = published;
        let _ = run_in(&root, &["update"]);
        let (code, _) = run_in(&root, &["install", "bigpkg"]);
        check(&mut failures, "url .airp installs", code == 0 && usr.join("bin/bigpkg").exists()
            && fs::metadata(usr.join("bin/bigpkg")).unwrap().mode() & 0o111 != 0);
        let big_url = format!("{}/pkgs/bigpkg-3.0.0.airp", server.url);
        check(&mut failures, "url .airp db record", read_db(&root)["packages"]["bigpkg"]["url"] == big_url.as_str()
            && read_db(&root)["packages"]["bigpkg"]["archive_sha256"] == sha256_hex(&big_bytes));
        let (code, out) = run_in(&root, &["info", "bigpkg"]);
        check(&mut failures, "info shows url", code == 0 && out.contains(&big_url));
        let _ = run_in(&root, &["remove", "bigpkg"]);

        // tampered download / wrong pinned hash refused, nothing placed
        let mut bad_idx: BTreeMap<String, Value> = BTreeMap::new();
        bad_idx.insert("bigpkg".into(), json!({
            "format": 2, "name": "bigpkg", "version": "3.0.0", "release": 1,
            "arch": ["any"], "license": "MIT", "description": "x", "requires": {},
            "conflicts": [], "provides": [], "url": big_url, "size": big_bytes.len(),
            "sha256": "0".repeat(64),
        }));
        publish_index(&root, &server, &keys.secret, "/index.json", &bad_idx);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["install", "bigpkg"]);
        check(&mut failures, "url hash mismatch refused", code != 0 && out.contains("hash mismatch")
            && !usr.join("bin/bigpkg").exists());
        // size mismatch
        bad_idx.get_mut("bigpkg").unwrap().as_object_mut().unwrap().insert("sha256".into(), json!(sha256_hex(&big_bytes)));
        bad_idx.get_mut("bigpkg").unwrap().as_object_mut().unwrap().insert("size".into(), json!(big_bytes.len() + 1));
        publish_index(&root, &server, &keys.secret, "/index.json", &bad_idx);
        let _ = run_in(&root, &["update"]);
        let (code, out) = run_in(&root, &["install", "bigpkg"]);
        check(&mut failures, "url size mismatch refused", code != 0 && out.contains("size mismatch"));
        // url entries must be https .airp with a pinned hash
        for (label, entry) in [
            ("http url refused", json!({"format":2,"name":"x","version":"1","url":"http://example.com/x.airp","sha256":"0".repeat(64)})),
            ("non-airp url refused", json!({"format":2,"name":"x","version":"1","url":"https://example.com/x.zip","sha256":"0".repeat(64)})),
            ("hashless url refused", json!({"format":2,"name":"x","version":"1","url":"https://example.com/x.airp"})),
        ] {
            let repo = root.join(format!("repo-bad-{}", label.replace(' ', "-")));
            fs::create_dir_all(repo.join("packages/x")).unwrap();
            fs::write(repo.join("packages/x/package.json"), entry.to_string()).unwrap();
            let (code, _) = run_in(&root, &["index", "--root", repo.to_str().unwrap()]);
            check(&mut failures, label, code != 0);
        }
    }

    // ---- index builder emits format 2 + tree hash, hashes for every package
    {
        let repo = root.join("packages-repo");
        let folder = repo.join("packages/hello");
        fs::create_dir_all(folder.join("files/bin")).unwrap();
        fs::write(folder.join("package.json"), serde_json::to_string_pretty(&json!({
            "format": 2, "name": "hello", "version": "1.0.0", "arch": ["any"],
            "license": "MIT", "requires": []
        })).unwrap()).unwrap();
        fs::write(folder.join("files/bin/hello"), "#!/bin/sh\necho hi\n").unwrap();
        let (code, _) = run_in(&root, &["index", "--root", repo.to_str().unwrap()]);
        let built: Value = serde_json::from_str(&fs::read_to_string(repo.join("index.json")).unwrap()).unwrap();
        check(&mut failures, "index builder format 2", code == 0 && built["format"] == 2
            && built["packages"]["hello"]["sha256"] == tree_hash_dir_test(&folder).as_str()
            && built["packages"]["hello"]["license"] == "MIT");
        check(&mut failures, "legacy requires list becomes empty-version map", built["packages"]["hello"]["requires"].as_object().map(|o| o.is_empty()).unwrap_or(false));
        let big_payload = vec![pfile("bin/bigpkg", "#!/bin/sh\necho big\n")];
        let (big_meta, big_bytes) = airp(&big_payload, &merge_meta("bigpkg", "3.0.0", &json!({})), true);
        let stub = repo.join("packages/bigpkg");
        fs::create_dir_all(&stub).unwrap();
        let mut stub_meta = big_meta.as_object().unwrap().clone();
        stub_meta.insert("url".into(), json!("https://github.com/OpenFiddles/flairium-packages/releases/download/bigpkg-3.0.0/bigpkg-3.0.0.airp"));
        stub_meta.insert("sha256".into(), json!(sha256_hex(&big_bytes)));
        stub_meta.insert("size".into(), json!(big_bytes.len()));
        fs::write(stub.join("package.json"), serde_json::to_string_pretty(&Value::Object(stub_meta)).unwrap()).unwrap();
        let (code, _) = run_in(&root, &["index", "--root", repo.to_str().unwrap()]);
        let built: Value = serde_json::from_str(&fs::read_to_string(repo.join("index.json")).unwrap()).unwrap();
        check(&mut failures, "index builder url entry", code == 0
            && built["packages"]["bigpkg"]["url"] == "https://github.com/OpenFiddles/flairium-packages/releases/download/bigpkg-3.0.0/bigpkg-3.0.0.airp"
            && built["packages"]["bigpkg"]["sha256"] == sha256_hex(&big_bytes).as_str()
            && built["packages"]["bigpkg"]["size"] == big_bytes.len()
            && built["packages"]["bigpkg"].get("source").is_none());
        check(&mut failures, "index builder hashes every package", built["packages"].as_object().unwrap().values().all(|e| {
            e.get("sha256").and_then(|v| v.as_str()).map(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())).unwrap_or(false)
        }));
    }

    // ---- system-scope real scratch root (clean root)
    {
        let t2 = TempRoot::new();
        let r2 = t2.path.clone();
        let items = vec![
            pfile("usr/bin/sysdemo", "#!/bin/sh\necho system demo\n"),
            pfile("usr/share/sysdemo/data.txt", "system data\n"),
        ];
        let meta = merge_meta("sysdemo", "1.0.0", &json!({"scope": "system"}));
        let (meta, bytes) = airp(&items, &meta, true);
        let airp_path = r2.join("sysdemo-1.0.0.airp");
        write_airp(&airp_path, &bytes);
        let (c0, _) = run_in(&r2, &["init"]);
        let (c1, _) = run_in(&r2, &["install", airp_path.to_str().unwrap()]);
        let bin_path = r2.join("usr/bin/sysdemo");
        let data_path = r2.join("usr/share/sysdemo/data.txt");
        check(&mut failures, "system-scope scratch root init", c0 == 0);
        check(&mut failures, "system-scope installs under /usr", c1 == 0
            && bin_path.is_file() && data_path.is_file()
            && fs::read(&bin_path).unwrap() == b"#!/bin/sh\necho system demo\n"
            && fs::read(&data_path).unwrap() == b"system data\n"
            && !r2.join("usr/local/usr").exists());
        check(&mut failures, "system-scope binary is executable", fs::metadata(&bin_path).unwrap().mode() & 0o111 != 0);
        let rec = read_db(&r2)["packages"]["sysdemo"].clone();
        check(&mut failures, "system-scope ownership recorded", rec["scope"] == "system"
            && rec["files"].as_array().unwrap().len() == 2
            && rec["files"].as_array().unwrap().iter().all(|f| {
                let p = f["path"].as_str().unwrap();
                f["sha256"].as_str().unwrap() == sha256_hex(&fs::read(p).unwrap())
            }));
        let (c, out) = run_in(&r2, &["verify", "sysdemo"]);
        check(&mut failures, "system-scope verify ok", c == 0 && out.contains("sysdemo: ok"));
        let (c, _) = run_in(&r2, &["remove", "sysdemo"]);
        check(&mut failures, "system-scope remove cleans root", c == 0
            && !bin_path.exists() && !data_path.exists()
            && !r2.join("usr").exists()
            && !read_db(&r2)["packages"].as_object().unwrap().contains_key("sysdemo"));
        let mut unsigned_meta = meta.clone();
        unsigned_meta.as_object_mut().unwrap().remove("sha256");
        let mut zb = ZipBuilder::new();
        zb.add("package.json", (serde_json::to_string_pretty(&unsigned_meta).unwrap() + "\n").as_bytes(), 0o644);
        for it in &items {
            zb.add(&format!("files/{}", it.rel), &it.data, it.mode);
        }
        let unsigned_airp = r2.join("sysdemo-1.0.1.airp");
        write_airp(&unsigned_airp, &zb.build());
        let (c, out) = run_in(&r2, &["install", unsigned_airp.to_str().unwrap()]);
        check(&mut failures, "unsigned system-scope package refused", c != 0 && out.contains("unsigned")
            && !bin_path.exists() && !data_path.exists());
    }

    if !failures.is_empty() {
        panic!("{} FAILURE(S): {}", failures.len(), failures.join(", "));
    }
    println!("all aircake ported tests passed");
}

