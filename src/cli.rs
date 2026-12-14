//! The command line: the local registry commands, plus the device commands.

use crate::crypto::{self, Identity};
use crate::daemon::{self, Options as DaemonOptions};
use crate::p2p;
use crate::skill;
use crate::state::{
    self, load_state, log_event, save_json, Fail, Paths, EXIT_ERR, EXIT_REFUSED, EXIT_UNSAFE,
};
use crate::vault;
use clap::{Parser, Subcommand};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "skill-manager",
    version,
    about = "Local skill registry with direct device-to-device sync"
)]
pub struct Cli {
    /// State folder (default: ~/.local/share/skill-manager)
    #[arg(long, global = true)]
    pub root: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Validate a skill folder and add it to the registry
    Add {
        folder: String,
        #[arg(long)]
        license: Option<String>,
        /// Provenance string (default: local:<path>)
        #[arg(long)]
        source: Option<String>,
    },
    /// Replace a skill and revoke the old allowances
    Update {
        folder: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        license: Option<String>,
    },
    /// List the registry
    List,
    /// Recheck every pinned file
    Verify { name: Option<String> },
    /// Allow a skill for one agent
    Allow { agent: String, name: String },
    /// Copy one allowed skill into a folder you name
    Sync {
        agent: String,
        name: String,
        #[arg(long = "to")]
        to: String,
    },
    /// Remove an allowance and the managed copies that still match: `revoke [agent] <name>`
    Revoke {
        #[arg(value_names = ["agent", "name"], num_args = 1..=2, required = true)]
        args: Vec<String>,
    },
    /// Always refused: this tool never stores secret values
    Secret { args: Vec<String> },
    /// Create this device's identity and vault
    Init {
        #[arg(long)]
        name: Option<String>,
    },
    /// Start a new device in a vault from a pairing code
    Join {
        code: String,
        #[arg(long)]
        name: Option<String>,
        /// No relay and no address lookup: loopback and direct addresses only
        #[arg(long)]
        offline: bool,
    },
    /// Devices of this vault
    Devices {
        #[command(subcommand)]
        action: DeviceCommand,
    },
    /// Run the automatic sync daemon (pair once, then changes travel alone)
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
    /// Pull from one member device, or from every member with a known address
    Pull {
        /// A device id, or id@host:port
        peer: Option<String>,
        /// No relay and no address lookup: loopback and direct addresses only
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DaemonCommand {
    /// Run the daemon in the foreground (for a systemd unit or a terminal)
    Run {
        /// No relay and no address lookup: loopback and direct addresses only
        #[arg(long)]
        offline: bool,
        /// Seconds between catch-up rounds with the members
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// One catch-up round, then exit (for a timer or a script)
        #[arg(long)]
        once: bool,
        /// Stop after this many seconds
        #[arg(long)]
        max_runtime: Option<u64>,
    },
    /// Show whether a daemon runs here, and what it last did
    Status,
}

#[derive(Subcommand, Debug)]
pub enum DeviceCommand {
    /// List this device and the members of the vault
    List,
    /// Show a one-time pairing code and wait for a new device
    Add {
        /// Seconds the pairing code stays valid
        #[arg(long, default_value_t = 300)]
        wait: u64,
        /// No relay and no address lookup: loopback and direct addresses only
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove a device: its key is rotated out of the vault
    Remove { device: String },
    /// Wait and serve sync sessions for members
    Serve {
        /// Seconds to keep serving sync sessions
        #[arg(long, default_value_t = 300)]
        wait: u64,
        /// No relay and no address lookup: loopback and direct addresses only
        #[arg(long)]
        offline: bool,
    },
}

pub fn run(cli: Cli) -> Result<(), Fail> {
    let p = Paths::resolve(cli.root.as_deref())?;
    p.ensure_root()?;
    match cli.command {
        Command::Add {
            folder,
            license,
            source,
        } => state::with_lock(&p, || {
            cmd_add(&p, &folder, license.as_deref(), source.as_deref())
        }),
        Command::Update {
            folder,
            name,
            license,
        } => state::with_lock(&p, || {
            cmd_update(&p, &folder, name.as_deref(), license.as_deref())
        }),
        Command::List => cmd_list(&p),
        Command::Verify { name } => cmd_verify(&p, name.as_deref()),
        Command::Allow { agent, name } => state::with_lock(&p, || cmd_allow(&p, &agent, &name)),
        Command::Sync { agent, name, to } => {
            state::with_lock(&p, || cmd_sync(&p, &agent, &name, &to))
        }
        Command::Revoke { args } => {
            let (agent, name) = match args.as_slice() {
                [name] => (None, name.clone()),
                [agent, name] => (Some(agent.clone()), name.clone()),
                _ => return Fail::err(EXIT_ERR, "usage: revoke [agent] <name>"),
            };
            state::with_lock(&p, || cmd_revoke(&p, agent.as_deref(), &name))
        }
        Command::Secret { .. } => Fail::err(
            EXIT_REFUSED,
            "refused: this tool does not store, show or forward secret values. Reference an \
             environment variable or an external secret store, and set the value there.",
        ),
        Command::Init { name } => state::with_lock(&p, || cmd_init(&p, name.as_deref())),
        Command::Join {
            code,
            name,
            offline,
        } => block(cmd_join(&p, &code, name.as_deref(), offline)),
        Command::Devices { action } => block(cmd_devices(&p, action)),
        Command::Daemon { action } => block(cmd_daemon(&p, action)),
        Command::Pull { peer, offline } => block(cmd_pull(&p, peer.as_deref(), offline)),
    }
}

fn block<F: std::future::Future<Output = Result<(), Fail>>>(future: F) -> Result<(), Fail> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot start async runtime: {e}")))?;
    runtime.block_on(future)
}

// --- helpers ---------------------------------------------------------------

fn skills(reg: &Value) -> &Map<String, Value> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    reg.get("skills")
        .and_then(Value::as_object)
        .unwrap_or_else(|| EMPTY.get_or_init(Map::new))
}

fn skills_mut(reg: &mut Value) -> &mut Map<String, Value> {
    if !reg.get("skills").is_some_and(Value::is_object) {
        if let Some(m) = reg.as_object_mut() {
            m.insert("skills".into(), Value::Object(Map::new()));
        }
    }
    reg.get_mut("skills")
        .and_then(Value::as_object_mut)
        .expect("skills is an object")
}

fn require_skill(reg: &Value, name: &str) -> Result<Map<String, Value>, Fail> {
    match skills(reg).get(name).and_then(Value::as_object) {
        Some(entry) => Ok(entry.clone()),
        None => Fail::err(EXIT_ERR, format!("unknown skill: {name}")),
    }
}

fn expand(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn absolute(path: &Path) -> Result<PathBuf, Fail> {
    std::path::absolute(path).map_err(|e| Fail::new(EXIT_UNSAFE, e.to_string()))
}

fn short_digest(digest: &str) -> String {
    digest.chars().take(16).collect()
}

// --- local commands --------------------------------------------------------

fn cmd_add(
    p: &Paths,
    folder: &str,
    license: Option<&str>,
    source: Option<&str>,
) -> Result<(), Fail> {
    let (mut reg, _agents) = load_state(p)?;
    let src = skill::inspect_source(&expand(folder), license)?;
    if skills(&reg).contains_key(&src.name) {
        return Fail::err(
            EXIT_ERR,
            format!("skill {} already in registry; use 'update'", src.name),
        );
    }
    skill::store_copy(&absolute(&expand(folder))?, p, &src.name)?;
    let source = source.map(str::to_string).unwrap_or_else(|| {
        format!(
            "local:{}",
            absolute(&expand(folder))
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        )
    });
    let entry = skill::skill_entry(&src, &source, &state::now());
    skills_mut(&mut reg).insert(src.name.clone(), Value::Object(entry));
    save_json(&p.registry(), &reg)?;
    log_event(p, "add", "ok", &src.name, "-", &short_digest(&src.digest));
    println!(
        "added {} {} ({} files, license: {})",
        src.name,
        short_digest(&src.digest),
        src.files.len(),
        src.license
    );
    Ok(())
}

fn cmd_update(
    p: &Paths,
    folder: &str,
    name: Option<&str>,
    license: Option<&str>,
) -> Result<(), Fail> {
    let (mut reg, mut agents) = load_state(p)?;
    let src = skill::inspect_source(&expand(folder), license)?;
    let name = name.map(str::to_string).unwrap_or_else(|| src.name.clone());
    if name != src.name {
        return Fail::err(
            EXIT_ERR,
            format!("folder name {} does not match {name}", src.name),
        );
    }
    let old = require_skill(&reg, &name)?;
    skill::verify_skill(p, &name, &old)?;

    let dest = p.store().join(&name);
    let staging = p
        .store()
        .join(format!(".{name}.new-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let content = staging.join("content");
    let backup = staging.join("old");
    skill::copy_managed(&absolute(&expand(folder))?, &content)?;
    let swapped = fs::rename(&dest, &backup).and_then(|()| fs::rename(&content, &dest));
    if let Err(e) = swapped {
        if backup.exists() && !dest.exists() {
            let _ = fs::rename(&backup, &dest);
        }
        let _ = fs::remove_dir_all(&staging);
        return Fail::err(EXIT_UNSAFE, format!("cannot replace the stored copy: {e}"));
    }
    let _ = fs::remove_dir_all(&staging);

    let mut entry = old.clone();
    entry.insert("description".into(), Value::from(src.description.clone()));
    entry.insert("license".into(), Value::from(src.license.clone()));
    entry.insert("digest".into(), Value::from(src.digest.clone()));
    entry.insert("files".into(), skill::files_value(&src.files));
    entry.insert(
        "prev".into(),
        Value::from(
            old.get("digest")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        ),
    );
    entry.insert("updated_at".into(), Value::from(state::now()));
    skills_mut(&mut reg).insert(name.clone(), Value::Object(entry));
    let (removed, kept) = skill::drop_targets(&mut agents, &name, &skill::files_of(&old), None);
    save_json(&p.registry(), &reg)?;
    save_json(&p.agents(), &agents)?;
    log_event(p, "update", "ok", &name, "-", &short_digest(&src.digest));
    println!(
        "updated {name} -> {}; old allowances revoked ({} copies removed)",
        short_digest(&src.digest),
        removed.len()
    );
    for dest in kept {
        println!("warn: kept modified copy: {dest} (not deleted, not allowed now)");
    }
    println!("run 'skill-manager allow <agent> {name}' to grant the new version");
    Ok(())
}

fn cmd_list(p: &Paths) -> Result<(), Fail> {
    let (reg, agents) = load_state(p)?;
    if skills(&reg).is_empty() {
        println!("registry is empty");
        return Ok(());
    }
    let mut holders: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(map) = agents.get("agents").and_then(Value::as_object) {
        for (who, rec) in map {
            if let Some(allowed) = rec.get("allowed").and_then(Value::as_object) {
                for name in allowed.keys() {
                    holders.entry(name.clone()).or_default().push(who.clone());
                }
            }
        }
    }
    let mut names: Vec<&String> = skills(&reg).keys().collect();
    names.sort();
    for name in names {
        let e = skills(&reg)
            .get(name)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let text = |key: &str| {
            e.get(key)
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string()
        };
        let mut who = holders.get(name).cloned().unwrap_or_default();
        who.sort();
        println!(
            "{name}\n  digest {}\n  license {}\n  source {}\n  agents {}\n  {}",
            text("digest"),
            text("license"),
            text("source"),
            if who.is_empty() {
                "-".to_string()
            } else {
                who.join(", ")
            },
            text("description")
        );
    }
    Ok(())
}

fn cmd_verify(p: &Paths, name: Option<&str>) -> Result<(), Fail> {
    let (reg, _agents) = load_state(p)?;
    let mut names: Vec<String> = match name {
        Some(n) => vec![require_skill(&reg, n)?
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(n)
            .to_string()],
        None => {
            let mut all: Vec<String> = skills(&reg).keys().cloned().collect();
            all.sort();
            all
        }
    };
    if names.is_empty() {
        return Fail::err(EXIT_ERR, "registry is empty");
    }
    let mut bad = 0;
    for name in names.drain(..) {
        let entry = require_skill(&reg, &name)?;
        match skill::verify_skill(p, &name, &entry) {
            Ok(()) => println!(
                "ok {name} {}",
                short_digest(
                    entry
                        .get("digest")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                )
            ),
            Err(e) => {
                bad += 1;
                eprintln!("FAIL {name}: {e}");
                log_event(p, "verify", "failed", &name, "-", &e.msg);
            }
        }
    }
    if bad > 0 {
        return Fail::err(EXIT_UNSAFE, format!("{bad} skill(s) failed verification"));
    }
    Ok(())
}

fn cmd_allow(p: &Paths, agent: &str, name: &str) -> Result<(), Fail> {
    let (reg, mut agents) = load_state(p)?;
    let entry = require_skill(&reg, name)?;
    skill::verify_skill(p, name, &entry)?;
    if !skill::valid_name(agent) {
        return Fail::err(EXIT_ERR, format!("invalid agent name: {agent}"));
    }
    let at = state::now();
    let map = agents
        .as_object_mut()
        .map(|m| {
            m.entry("agents")
                .or_insert_with(|| Value::Object(Map::new()))
        })
        .and_then(Value::as_object_mut)
        .expect("agents is an object");
    let rec = map.entry(agent.to_string()).or_insert_with(|| {
        let mut r = Map::new();
        r.insert("allowed".into(), Value::Object(Map::new()));
        r.insert("targets".into(), Value::Object(Map::new()));
        Value::Object(r)
    });
    let rec = rec.as_object_mut().expect("agent record is an object");
    rec.entry("allowed".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .expect("allowed is an object")
        .insert(name.to_string(), Value::from(at));
    rec.entry("targets".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .expect("targets is an object")
        .entry(name.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    save_json(&p.agents(), &agents)?;
    log_event(p, "allow", "ok", name, agent, "");
    println!("allowed {name} for agent {agent}");
    Ok(())
}

fn cmd_sync(p: &Paths, agent: &str, name: &str, to: &str) -> Result<(), Fail> {
    let (reg, mut agents) = load_state(p)?;
    let entry = require_skill(&reg, name)?;
    let allowed = agents
        .get("agents")
        .and_then(|a| a.get(agent))
        .and_then(|r| r.get("allowed"))
        .and_then(|a| a.get(name))
        .is_some();
    if !allowed {
        return Fail::err(
            EXIT_UNSAFE,
            format!("{name} is not allowed for agent {agent}; run allow first"),
        );
    }
    skill::verify_skill(p, name, &entry)?;
    let base = absolute(&expand(to))?;
    if let Ok(meta) = fs::symlink_metadata(&base) {
        if meta.file_type().is_symlink() {
            return Fail::err(EXIT_UNSAFE, "refused: target folder is a symlink");
        }
        if !meta.is_dir() {
            return Fail::err(
                EXIT_UNSAFE,
                format!("refused: --to is not a folder: {}", base.display()),
            );
        }
    }
    fs::create_dir_all(&base)?;
    let dest = base.join(name);
    if !dest.starts_with(&base) || dest == base {
        return Fail::err(EXIT_UNSAFE, "refused: target path escapes --to");
    }
    let files = skill::files_of(&entry);
    if fs::symlink_metadata(&dest).is_ok() {
        if !skill::target_matches(&dest, name, &files) {
            return Fail::err(
                EXIT_UNSAFE,
                format!(
                    "refused: {} exists and is not an unmodified managed copy",
                    dest.display()
                ),
            );
        }
        fs::remove_dir_all(&dest)?;
    }
    let staging = base.join(format!(".{name}.sync-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let content = staging.join("content");
    skill::copy_managed(&p.store().join(name), &content)?;
    let got = skill::scan_tree(&content)?;
    if got != files {
        let _ = fs::remove_dir_all(&staging);
        return Fail::err(EXIT_UNSAFE, "refused: stored copy changed while syncing");
    }
    skill::write_marker(
        &content,
        name,
        entry
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )?;
    fs::rename(&content, &dest)?;
    let _ = fs::remove_dir_all(&staging);
    let targets = agents
        .as_object_mut()
        .map(|m| {
            m.entry("agents")
                .or_insert_with(|| Value::Object(Map::new()))
        })
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(agent))
        .and_then(Value::as_object_mut)
        .and_then(|r| {
            r.entry("targets")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
        })
        .and_then(|t| {
            t.entry(name.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
        })
        .ok_or_else(|| Fail::new(EXIT_UNSAFE, "cannot record the managed copy"))?;
    let dest_text = dest.display().to_string();
    if !targets
        .iter()
        .any(|v| v.as_str() == Some(dest_text.as_str()))
    {
        targets.push(Value::from(dest_text.clone()));
    }
    save_json(&p.agents(), &agents)?;
    log_event(p, "sync", "ok", name, agent, &dest_text);
    println!("synced {name} -> {dest_text}");
    Ok(())
}

fn cmd_revoke(p: &Paths, agent: Option<&str>, name: &str) -> Result<(), Fail> {
    let (reg, mut agents) = load_state(p)?;
    let entry = require_skill(&reg, name)?;
    if let Some(agent) = agent {
        if agents.get("agents").and_then(|a| a.get(agent)).is_none() {
            return Fail::err(EXIT_ERR, format!("unknown agent: {agent}"));
        }
    }
    let (removed, kept) = skill::drop_targets(&mut agents, name, &skill::files_of(&entry), agent);
    save_json(&p.agents(), &agents)?;
    log_event(
        p,
        "revoke",
        "ok",
        name,
        agent.unwrap_or("-"),
        &format!("removed={} kept={}", removed.len(), kept.len()),
    );
    println!(
        "revoked {name} for {}: {} managed copies removed",
        agent.unwrap_or("all agents"),
        removed.len()
    );
    for dest in kept {
        println!("warn: kept modified copy (not deleted): {dest}");
    }
    Ok(())
}

// --- device commands -------------------------------------------------------

fn identity(p: &Paths) -> Result<Identity, Fail> {
    crypto::load_identity(p)
}

fn cmd_init(p: &Paths, name: Option<&str>) -> Result<(), Fail> {
    let identity = identity(p)?;
    if vault::load(p)?.is_some() {
        return Fail::err(
            EXIT_ERR,
            "a vault already exists here; this device is initialized",
        );
    }
    let name = name
        .map(str::to_string)
        .unwrap_or_else(|| vault::short_id(&identity));
    let mut vault = vault::Vault::new(&identity, &name)?;
    vault::save(p, &mut vault, &identity)?;
    vault::save_device_name(p, &identity, &name)?;
    log_event(
        p,
        "init",
        "ok",
        &vault.vault_id,
        "-",
        &vault::short(&identity.id()),
    );
    println!("device {} ({name})", identity.id());
    println!("vault {} created", vault.vault_id);
    println!("next: 'skill-manager devices add' on this device, then 'skill-manager join <code>' on the other");
    Ok(())
}

async fn cmd_join(p: &Paths, code: &str, name: Option<&str>, offline: bool) -> Result<(), Fail> {
    let identity = identity(p)?;
    let name = name
        .map(str::to_string)
        .unwrap_or_else(|| vault::short_id(&identity));
    let vault_id = p2p::pair_join(p, &identity, code, offline, Some(&name)).await?;
    println!(
        "joined vault {vault_id} as device {} ({name})",
        identity.id()
    );
    Ok(())
}

async fn cmd_devices(p: &Paths, action: DeviceCommand) -> Result<(), Fail> {
    match action {
        DeviceCommand::List => {
            let vault = vault::require(p)?;
            let identity = identity(p)?;
            let me = identity.id();
            for member in &vault.members {
                let tag = if member.id == me {
                    " (this device)"
                } else {
                    ""
                };
                println!(
                    "{}  {}{}\n  addr {}",
                    vault::short(&member.id),
                    member.name,
                    tag,
                    if member.addr.is_empty() {
                        "-".to_string()
                    } else {
                        member.addr.join(", ")
                    }
                );
            }
            for gone in &vault.revoked {
                println!(
                    "{}  {} (removed {})",
                    vault::short(&gone.id),
                    gone.name,
                    gone.at
                );
            }
            println!("epoch {}", vault.epoch);
            Ok(())
        }
        DeviceCommand::Add {
            wait,
            offline,
            name,
        } => {
            let identity = identity(p)?;
            let device_name = name.unwrap_or_else(|| vault::short_id(&identity));
            vault::save_device_name(p, &identity, &device_name)?;
            let offer = p2p::pair_offer(p, &identity, offline, Some(&device_name)).await?;
            println!("code: {}", offer.ticket);
            println!("on the other device run: skill-manager join <code>");
            println!("the code works once and expires in {wait} seconds");
            let member = offer.wait(Duration::from_secs(wait)).await?;
            println!("paired {} ({})", member.name, member.id);
            Ok(())
        }
        DeviceCommand::Remove { device } => {
            let identity = identity(p)?;
            let _lock = crate::state::lock(p)?;
            let mut vault = vault::require(p)?;
            let target = if let Some(m) = vault.member(&device) {
                m.id.clone()
            } else if let Some(m) = vault.member_by_name(&device) {
                m.id.clone()
            } else {
                let matches: Vec<String> = vault
                    .members
                    .iter()
                    .filter(|m| m.id.starts_with(&device))
                    .map(|m| m.id.clone())
                    .collect();
                match matches.len() {
                    1 => matches[0].clone(),
                    0 => return Fail::err(EXIT_ERR, format!("unknown device: {device}")),
                    _ => {
                        return Fail::err(
                            EXIT_ERR,
                            format!("device id prefix is ambiguous: {device}"),
                        )
                    }
                }
            };
            vault.revoke_member(&identity, &target)?;
            vault::save(p, &mut vault, &identity)?;
            log_event(p, "device-remove", "ok", "-", "-", &vault::short(&target));
            println!(
                "removed {} and rotated the vault key to epoch {}",
                vault::short(&target),
                vault.epoch
            );
            Ok(())
        }
        DeviceCommand::Serve { wait, offline } => {
            let identity = identity(p)?;
            println!("serving sync sessions for {wait} seconds");
            let reports = p2p::serve(p, &identity, offline, Duration::from_secs(wait)).await?;
            for report in reports {
                print_report(&report);
            }
            Ok(())
        }
    }
}

async fn cmd_daemon(p: &Paths, action: DaemonCommand) -> Result<(), Fail> {
    match action {
        DaemonCommand::Status => {
            let status = daemon::status(p)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        DaemonCommand::Run {
            offline,
            interval,
            once,
            max_runtime,
        } => {
            let identity = identity(p)?;
            vault::require(p)?;
            let opts = DaemonOptions {
                offline,
                interval: Duration::from_secs(interval.max(1)),
                once,
                max_runtime: max_runtime.map(Duration::from_secs),
                ..DaemonOptions::default()
            };
            if once {
                println!("one catch-up round");
            } else {
                println!(
                    "daemon for device {} watching every {} ms, catch-up every {} s",
                    vault::short(&identity.id()),
                    opts.watch.as_millis(),
                    opts.interval.as_secs()
                );
            }
            let summary = daemon::run(p, &identity, opts).await?;
            if summary.synced.is_empty() && summary.failed.is_empty() {
                println!("no member to sync with yet");
            }
            if !summary.synced.is_empty() {
                println!("synced: {}", summary.synced.len());
            }
            if !summary.applied.is_empty() {
                println!("applied: {}", summary.applied.join(", "));
            }
            if !summary.failed.is_empty() {
                eprintln!("failed: {}", summary.failed.len());
            }
            Ok(())
        }
    }
}

async fn cmd_pull(p: &Paths, peer: Option<&str>, offline: bool) -> Result<(), Fail> {
    let identity = identity(p)?;
    let vault = vault::require(p)?;
    let targets: Vec<(String, Vec<String>)> = match peer {
        Some(text) => vec![p2p::parse_peer(text)?],
        None => vault
            .members
            .iter()
            .filter(|m| m.id != identity.id() && !m.addr.is_empty())
            .map(|m| (m.id.clone(), m.addr.clone()))
            .collect(),
    };
    if targets.is_empty() {
        return Fail::err(
            EXIT_ERR,
            "no member device with an address; pair one first, or give id@host:port",
        );
    }
    let total = targets.len();
    let mut ok = 0;
    for (who, addrs) in targets {
        match p2p::sync_with(p, &identity, &who, &addrs, offline).await {
            Ok(report) => {
                ok += 1;
                println!("synced with {}", p2p::describe(&vault, &who));
                print_report(&report);
            }
            Err(e) => eprintln!("FAIL {}: {e}", p2p::describe(&vault, &who)),
        }
    }
    if ok == 0 {
        return Fail::err(
            EXIT_UNSAFE,
            format!("no member device could be reached ({total} tried)"),
        );
    }
    Ok(())
}

fn print_report(report: &p2p::Report) {
    if !report.applied.is_empty() {
        println!("  applied: {}", report.applied.join(", "));
    }
    if !report.unchanged.is_empty() {
        println!("  unchanged: {}", report.unchanged.join(", "));
    }
    for warning in &report.warnings {
        println!("  warn: {warning}");
    }
}
