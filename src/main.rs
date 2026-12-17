mod db;
mod forge;
mod install;
mod meta;
mod minisign;
mod sources;
mod unpack;
mod util;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::db::{
    acquire_writer_lock, load_db, release_writer_lock, save_db, sync_compat_files, WriterLock,
};
use crate::forge::ForgeClient;
use crate::install::{
    autoremove, install_entry, install_names, read_airp_meta, recover_if_needed,
    recover_pending_transaction, remove_package, verify,
};
use crate::meta::{compare_versions, normalize_meta, not_found};
use crate::sources::{
    change_main_mirror, cmd_index, cmd_keygen, cmd_keys, cmd_source, index_specs, load_sources,
    merged_index, SourceArgs,
};
use crate::util::{load_json, machine, paths, COMMANDS, VERSION};

#[derive(Parser)]
#[command(name = "aircake", version = VERSION, about = "AirCake: the FlairiumOS package manager")]
struct Cli {
    #[arg(short = 'y', long = "yes", global = true, help = "answer yes to prompts")]
    yes: bool,
    #[arg(long = "refresh", global = true, help = "ignore the index cache")]
    refresh: bool,
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    Update,
    Install { pkg: Vec<String> },
    Remove { pkg: String },
    Upgrade { pkg: Option<String> },
    Outdated,
    Autoremove {
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    Info { pkg: String },
    Installed,
    Verify { pkg: Option<String> },
    List,
    Search { query: Vec<String> },
    Change { spec: String },
    Source {
        action: String,
        spec: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        enable: bool,
        #[arg(long = "trusted-key")]
        trusted_key: Option<String>,
    },
    Fetch { pkg: String, file: String },
    Index {
        #[arg(long, default_value = ".")]
        root: String,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        key: Option<String>,
        #[arg(long = "trusted-comment")]
        trusted_comment: Option<String>,
    },
    Keys,
    Keygen {
        #[arg(long)]
        secret: String,
        #[arg(long)]
        public: String,
        #[arg(long)]
        force: bool,
    },
    Completion { shell: String },
}

fn completion_script(shell: &str) -> Result<String, String> {
    let cmds = COMMANDS.join(" ");
    match shell {
        "bash" => Ok(format!(
            "_aircake() {{ local cur=${{COMP_WORDS[COMP_CWORD]}}; COMPREPLY=( $(compgen -W '{} --yes --refresh' -- \"$cur\") ); }}\ncomplete -F _aircake aircake\n",
            cmds
        )),
        "zsh" => Ok(format!(
            "#compdef aircake\n_arguments '1:command:({})' '*:package:_files'\n",
            cmds
        )),
        "fish" => {
            let lines: Vec<String> = COMMANDS
                .iter()
                .map(|c| format!("complete -c aircake -n '__fish_use_subcommand' -a {}", c))
                .collect();
            Ok(lines.join("\n") + "\n")
        }
        _ => Err(format!("Unknown shell '{}' (want bash, zsh or fish)", shell)),
    }
}

fn print_index(index: &BTreeMap<String, Value>, needle: &str) {
    let mut shown = 0;
    for (name, entry) in index {
        let description = entry.get("description").and_then(|v| v.as_str()).unwrap_or("");
        if !needle.is_empty() && !format!("{} {}", name, description).to_lowercase().contains(needle) {
            continue;
        }
        let source_name = entry.get("_source_name").and_then(|v| v.as_str()).unwrap_or("main");
        let origin = if source_name == "main" {
            String::new()
        } else {
            format!("  [{}]", source_name)
        };
        let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("?");
        println!("{:<18} {:<9} {}{}", name, version, description, origin);
        shown += 1;
    }
    if shown == 0 {
        if needle.is_empty() {
            println!("The index is empty.");
        } else {
            println!("No package matches.");
        }
    }
}

fn display_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        Value::Null => String::new(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn run(cli: &Cli, client: &ForgeClient) -> Result<(), String> {
    let p = paths();
    let cmd = &cli.cmd;
    match cmd {
        None => {
            let installed = load_db()?;
            let sources = load_sources();
            let enabled = sources
                .iter()
                .filter(|s| s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false))
                .count();
            println!("aircake — the FlairiumOS package manager");
            println!(
                "  {} package(s) installed; main mirror {}; {}/{} extra source(s) enabled",
                installed.len(),
                client.index_spec(),
                enabled,
                sources.len()
            );
            println!("  commands: {}", COMMANDS.join(" "));
            println!("  try: aircake update && aircake list");
        }
        Some(Commands::Init) => {
            std::fs::create_dir_all(&p.base).map_err(|e| e.to_string())?;
            if !p.db.exists() {
                save_db(&BTreeMap::new())?;
            }
            if !p.manifest.exists() {
                let packages = load_db()?;
                sync_compat_files(&packages)?;
            }
            println!(
                "Initialized AirCake ({}-musl / Plasma 6) at {}",
                machine(),
                p.base.display()
            );
        }
        Some(Commands::Change { spec }) => change_main_mirror(spec)?,
        Some(Commands::Source { action, spec, name, enable, trusted_key }) => {
            if action == "add" && spec.as_deref().unwrap_or("").is_empty() {
                return Err("source add needs a URL or repository spec".into());
            }
            if matches!(action.as_str(), "enable" | "disable" | "remove")
                && spec.as_deref().unwrap_or("").is_empty()
            {
                return Err(format!("source {} needs a source name", action));
            }
            cmd_source(&SourceArgs {
                action: action.clone(),
                spec: spec.clone(),
                name: name.clone(),
                enable: *enable,
                trusted_key: trusted_key.clone(),
            })?;
        }
        Some(Commands::Fetch { pkg, file }) => {
            println!("{}", client.fetch_raw(pkg, file, false)?);
        }
        Some(Commands::List) => {
            let index = merged_index(client, cli.refresh)?;
            print_index(&index, "");
        }
        Some(Commands::Search { query }) => {
            let needle = query.join(" ").to_lowercase();
            let index = merged_index(client, cli.refresh)?;
            print_index(&index, &needle);
        }
        Some(Commands::Index { root, sign, key, trusted_comment }) => {
            let mut root_path = PathBuf::from(root);
            if let Ok(canon) = std::fs::canonicalize(&root_path) {
                root_path = canon;
            } else if !root_path.is_absolute() {
                if let Ok(cwd) = std::env::current_dir() {
                    root_path = cwd.join(root_path);
                }
            }
            cmd_index(&root_path, *sign, key.as_deref(), trusted_comment.as_deref())?;
        }
        Some(Commands::Keys) => cmd_keys()?,
        Some(Commands::Keygen { secret, public, force }) => cmd_keygen(secret, public, *force)?,
        Some(Commands::Update) => {
            let index = merged_index(client, true)?;
            println!(
                "[AirCake] Index updated: {} package(s) from {} source(s).",
                index.len(),
                index_specs(client).len()
            );
        }
        Some(Commands::Outdated) => {
            let index = merged_index(client, cli.refresh)?;
            let packages = load_db()?;
            let mut stale = 0;
            for (name, rec) in &packages {
                let entry = match index.get(name) {
                    Some(e) => e,
                    None => continue,
                };
                let ev = entry.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0");
                let er = entry.get("release").and_then(|v| v.as_i64()).unwrap_or(1);
                if compare_versions(ev, &rec.version) > 0 || (ev == rec.version && er > rec.release) {
                    println!("{:<18} {} -> {}", name, rec.version, ev);
                    stale += 1;
                }
            }
            if stale == 0 {
                println!("Everything is up to date.");
            }
        }
        Some(Commands::Autoremove { dry_run }) => {
            autoremove(*dry_run)?;
        }
        Some(Commands::Completion { shell }) => {
            print!("{}", completion_script(shell)?);
        }
        Some(Commands::Installed) => {
            let packages = load_db()?;
            if packages.is_empty() {
                println!("No packages installed.");
            }
            for (name, rec) in &packages {
                println!("{:<18} {:<9} {}", name, rec.version, rec.reason);
            }
        }
        Some(Commands::Info { pkg }) => {
            let index = merged_index(client, cli.refresh)?;
            let lower = pkg.to_lowercase();
            let installed_map = load_db()?;
            let entry = index.get(&lower);
            let installed = installed_map.get(&lower);
            if entry.is_none() && installed.is_none() {
                return Err(not_found(&lower, &index));
            }
            let shown: Value = match (entry, installed) {
                (Some(e), _) => e.clone(),
                (None, Some(rec)) => serde_json::to_value(rec).map_err(|e| e.to_string())?,
                _ => Value::Null,
            };
            for key in [
                "name", "version", "release", "arch", "license", "maintainer", "homepage",
                "description", "scope", "requires", "conflicts", "provides", "source", "url",
                "sha256", "size",
            ] {
                let v = match shown.get(key) {
                    Some(v) => v,
                    None => continue,
                };
                let empty = match v {
                    Value::Null => true,
                    Value::String(s) => s.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    Value::Object(o) => o.is_empty(),
                    _ => false,
                };
                if empty {
                    continue;
                }
                println!("{:<12} {}", key, display_value(v));
            }
            let inst = installed.map(|r| r.version.clone()).unwrap_or_else(|| "no".into());
            println!("{:<12} {}", "installed", inst);
        }
        Some(Commands::Verify { pkg }) => verify(pkg.as_deref())?,
        Some(Commands::Install { pkg }) => {
            let mut pkgs = pkg.clone();
            if pkgs.is_empty() {
                let manifest = load_json(&p.manifest, serde_json::json!({"dependencies": {}}));
                if let Some(deps) = manifest.get("dependencies").and_then(|v| v.as_object()) {
                    pkgs = deps
                        .keys()
                        .map(|k| k.rsplit('/').next().unwrap_or("").to_string())
                        .collect();
                }
                if pkgs.is_empty() {
                    println!("Nothing to install.");
                    return Ok(());
                }
            }
            let airps: Vec<String> = pkgs.iter().filter(|r| r.ends_with(".airp")).cloned().collect();
            let rest: Vec<String> = pkgs.iter().filter(|r| !r.ends_with(".airp")).cloned().collect();
            let mut index = if !rest.is_empty() {
                merged_index(client, cli.refresh)?
            } else {
                BTreeMap::new()
            };
            let mut names: Vec<String> = Vec::new();
            let mut direct: Vec<String> = Vec::new();
            for raw in &rest {
                let lower = raw.to_lowercase();
                if index.contains_key(&lower) || (!raw.contains(':') && !raw.contains('/')) {
                    names.push(lower);
                } else {
                    direct.push(raw.clone());
                }
            }
            if !names.is_empty() {
                install_names(client, &names, &index, &BTreeSet::new())?;
            }
            for raw in &airps {
                let path = PathBuf::from(raw);
                if !path.is_file() {
                    return Err(format!("{}: no such .airp file", raw));
                }
                let meta = read_airp_meta(&path)?;
                let requires_nonempty = meta
                    .get("requires")
                    .and_then(|v| v.as_object())
                    .map(|o| !o.is_empty())
                    .unwrap_or(false);
                if requires_nonempty && index.is_empty() {
                    index = merged_index(client, cli.refresh)?;
                }
                let mut entry = meta.as_object().cloned().unwrap_or_default();
                entry.insert("source".into(), Value::String(format!("airp:{}", raw)));
                entry.insert("_source".into(), Value::String(format!("airp:{}", raw)));
                entry.insert("_source_name".into(), Value::String("airp".into()));
                entry.insert("_airp_path".into(), Value::String(raw.clone()));
                install_entry(client, &Value::Object(entry), "explicit", &index, 0)?;
            }
            for raw in &direct {
                let sub_name = raw
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_lowercase();
                let mut entry = normalize_meta(
                    &serde_json::json!({"name": sub_name, "source": raw}),
                    "package",
                )?;
                let obj = entry.as_object_mut().unwrap();
                obj.insert("source".into(), Value::String(raw.clone()));
                obj.insert("_source".into(), Value::String(raw.clone()));
                obj.insert("_source_name".into(), Value::String("direct".into()));
                install_entry(client, &entry, "explicit", &index, 0)?;
            }
        }
        Some(Commands::Upgrade { pkg }) => {
            let index = merged_index(client, cli.refresh)?;
            let packages = load_db()?;
            let targets: Vec<String> = match pkg {
                Some(p) => vec![p.to_lowercase()],
                None => packages.keys().cloned().collect(),
            };
            let mut upgraded = 0;
            for name in &targets {
                let rec = match packages.get(name) {
                    Some(r) => r,
                    None => return Err(format!("{} is not installed", name)),
                };
                let entry = match index.get(name) {
                    Some(e) => e,
                    None => {
                        println!("{}: not in any enabled source, skipping", name);
                        continue;
                    }
                };
                let ev = entry.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0");
                let er = entry.get("release").and_then(|v| v.as_i64()).unwrap_or(1);
                let newer = compare_versions(ev, &rec.version) > 0 || (ev == rec.version && er > rec.release);
                if !newer {
                    println!("{} {} is up to date", name, rec.version);
                    continue;
                }
                let mut force = BTreeSet::new();
                force.insert(name.clone());
                install_names(client, &[name.clone()], &index, &force)?;
                upgraded += 1;
            }
            if !targets.is_empty() && upgraded == 0 {
                println!("Everything is up to date.");
            }
        }
        Some(Commands::Remove { pkg }) => remove_package(pkg)?,
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let _ = cli.yes;
    let client = ForgeClient::new();
    let p = paths();
    let needs_lock = match &cli.cmd {
        Some(Commands::Init)
        | Some(Commands::Install { .. })
        | Some(Commands::Remove { .. })
        | Some(Commands::Upgrade { .. }) => true,
        Some(Commands::Autoremove { dry_run }) => !*dry_run,
        _ => false,
    };
    let mut lock: Option<WriterLock> = None;
    let result: Result<(), String> = (|| {
        if needs_lock {
            let l = acquire_writer_lock()?;
            lock = Some(l);
            recover_pending_transaction()?;
        } else if p.journal.exists() {
            recover_if_needed()?;
        }
        run(&cli, &client)
    })();
    if let Some(l) = &lock {
        release_writer_lock(l);
    }
    if let Err(e) = result {
        if e.starts_with("PermissionError") || e.contains("Permission denied") {
            eprintln!("Error: Run as root (or doas/sudo) to modify FlairiumOS system directories.");
        } else {
            eprintln!("Error: {}", e);
        }
        std::process::exit(1);
    }
}
