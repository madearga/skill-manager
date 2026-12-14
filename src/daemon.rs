//! The background daemon: watch local state, tell the other members, and sync.
//!
//! One pairing is enough: after that this loop watches the registry and the
//! stored skill folders, announces a change on the private gossip topic, catches
//! up with every known member at start and after a failure with growing delay,
//! and serves sessions that members open towards this device. Nothing here
//! allows a skill for an agent: a change that arrived is written and verified,
//! but `allow` stays a local decision.

use crate::crypto::Identity;
use crate::p2p;
use crate::state::{self, now, Fail, Paths, EXIT_ERR, EXIT_UNSAFE};
use crate::vault::{self, Vault};
use futures_lite::StreamExt;
use iroh_gossip::{Event, Gossip, GossipTopic, JoinOptions};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

/// How long one device waits before it dials a member that failed again.
const BACKOFF_START: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct Options {
    pub offline: bool,
    /// Longest wait between two catch-up rounds with the members.
    pub interval: Duration,
    /// How often the watcher looks at the state files.
    pub watch: Duration,
    /// One catch-up round over every known member, then stop.
    pub once: bool,
    /// Stop after this long; `None` runs until the process ends.
    pub max_runtime: Option<Duration>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            offline: false,
            interval: Duration::from_secs(60),
            watch: Duration::from_millis(500),
            once: false,
            max_runtime: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub synced: Vec<String>,
    pub failed: Vec<String>,
    pub applied: Vec<String>,
}

struct PeerState {
    addrs: Vec<String>,
    tries: u32,
    next_at: tokio::time::Instant,
}

struct Outcome {
    peer: String,
    result: Result<p2p::Report, Fail>,
}

/// Runs the daemon. With `once` it does one catch-up round and returns.
pub async fn run(p: &Paths, identity: &Identity, opts: Options) -> Result<Summary, Fail> {
    let mut summary = Summary::default();
    if opts.once {
        return catch_up(p, identity, &opts, &mut summary).await;
    }
    let vault = vault::require(p)?;
    let endpoint = p2p::bind(p, identity, opts.offline).await?;
    let gossip = Gossip::builder()
        .alpn(p2p::GOSSIP_ALPN)
        .spawn(endpoint.clone());
    let mut topic = Some(subscribe(&gossip, &vault, identity).await?);
    let mut epoch = vault.epoch;
    let mut members: BTreeSet<String> = vault.members.iter().map(|m| m.id.clone()).collect();
    let now_at = tokio::time::Instant::now();
    let mut peers: BTreeMap<String, PeerState> = vault
        .peers(&identity.id())
        .into_iter()
        .map(|(id, addrs)| {
            (
                id,
                PeerState {
                    addrs,
                    tries: 0,
                    next_at: now_at,
                },
            )
        })
        .collect();
    let mut in_flight: BTreeSet<String> = BTreeSet::new();
    let mut sessions: HashMap<String, AbortHandle> = HashMap::new();
    let busy = Arc::new(AtomicBool::new(false));
    let (tx, mut results) = mpsc::channel::<Outcome>(32);
    let mut fingerprint = state_fingerprint(p);
    let mut pending = pending_digest(p);
    let mut ticker = tokio::time::interval(opts.watch.max(Duration::from_millis(200)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let deadline = opts.max_runtime.map(|d| tokio::time::Instant::now() + d);
    write_info(p, &opts, &vault, peers.len())?;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                // 1. A vault write can remove a device while it is connected.
                if let Ok(Some(fresh)) = vault::load(p) {
                    if fresh.epoch != epoch {
                        epoch = fresh.epoch;
                        members = fresh.members.iter().map(|m| m.id.clone()).collect();
                        for gone in &fresh.revoked {
                            if let Some(handle) = sessions.remove(&gone.id) {
                                handle.abort();
                                state::log_event(p, "daemon", "revoked", "-", "-",
                                    &format!("stopped a live session with {}", vault::short(&gone.id)));
                            }
                            peers.remove(&gone.id);
                            in_flight.remove(&gone.id);
                        }
                        for member in &fresh.members {
                            peers.entry(member.id.clone()).or_insert_with(|| PeerState {
                                addrs: member.addr.clone(),
                                tries: 0,
                                next_at: tokio::time::Instant::now(),
                            });
                        }
                        // A new key means a new topic: the removed device cannot
                        // compute it.
                        if let Ok(fresh_topic) = subscribe(&gossip, &fresh, identity).await {
                            topic = Some(fresh_topic);
                        }
                    }
                }

                // 2. Local changes: announce them and sync soon.
                if !busy.load(Ordering::SeqCst) {
                    let fresh = state_fingerprint(p);
                    if fresh != fingerprint {
                        fingerprint = fresh;
                        let digest = registry_digest(p);
                        announce(p, identity, &mut topic, &digest).await;
                        pending = Some(digest.clone());
                        save_pending(p, &digest)?;
                        for peer in peers.values_mut() {
                            peer.next_at = tokio::time::Instant::now();
                        }
                    }
                } else {
                    fingerprint = state_fingerprint(p);
                }

                // 3. Catch up with whatever is due, including after a restart.
                let at = tokio::time::Instant::now();
                for (id, peer) in peers.iter_mut() {
                    if in_flight.contains(id) || peer.next_at > at {
                        continue;
                    }
                    let (p, identity, addrs, tx, busy, endpoint) = (
                        p.clone(),
                        identity.clone(),
                        peer.addrs.clone(),
                        tx.clone(),
                        busy.clone(),
                        endpoint.clone(),
                    );
                    let who = id.clone();
                    in_flight.insert(who.clone());
                    busy.store(true, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let result =
                            p2p::sync_over(&p, &identity, &endpoint, &who, &addrs).await;
                        busy.store(false, Ordering::SeqCst);
                        let _ = tx.send(Outcome { peer: who, result }).await;
                    });
                }
                write_info(p, &opts, &vault, peers.len())?;
            }

            Some(outcome) = results.recv() => {
                in_flight.remove(&outcome.peer);
                let at = tokio::time::Instant::now();
                match outcome.result {
                    Ok(report) => {

                        summary.synced.push(outcome.peer.clone());
                        summary.applied.extend(report.applied.clone());
                        state::log_event(
                            p, "daemon-sync", "ok", "-", "-",
                            &format!(
                                "peer={} applied={} needed={} reused={} bytes={}",
                                vault::short(&outcome.peer),
                                report.applied.len(),
                                report.needed.len(),
                                report.reused.len(),
                                report.received
                            ),
                        );
                        if let Some(peer) = peers.get_mut(&outcome.peer) {
                            peer.tries = 0;
                            peer.next_at = at + opts.interval;
                        }
                        fingerprint = state_fingerprint(p);
                        if pending.take().is_some() {
                            let _ = fs::remove_file(p.pending());
                        }
                    }
                    Err(e) => {
                        summary.failed.push(outcome.peer.clone());
                        let tries = peers.get(&outcome.peer).map(|p| p.tries).unwrap_or(0) + 1;
                        let wait = BACKOFF_START
                            .saturating_mul(1u32 << tries.min(7))
                            .min(BACKOFF_MAX);
                        if let Some(peer) = peers.get_mut(&outcome.peer) {
                            peer.tries = tries;
                            peer.next_at = at + wait;
                        }
                        state::log_event(
                            p, "daemon-sync", "failed", "-", "-",
                            &format!("peer={}: {}", vault::short(&outcome.peer), e.msg),
                        );
                    }
                }
                write_info(p, &opts, &vault, peers.len())?;
            }

            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(conn) = incoming.accept() else { continue };
                let Ok(conn) = conn.await else { continue };
                let alpn = conn.alpn().to_vec();
                if alpn == p2p::GOSSIP_ALPN {
                    let gossip = gossip.clone();
                    tokio::spawn(async move {
                        let _ = gossip.handle_connection(conn).await;
                    });
                } else if alpn == p2p::SYNC_ALPN {
                    let peer = conn.remote_id().to_z32();
                    let (p, identity, tx) = (p.clone(), identity.clone(), tx.clone());
                    let who = peer.clone();
                    let handle = tokio::spawn(async move {
                        let result = p2p::handle_connection(&p, &identity, conn).await;
                        let _ = tx.send(Outcome { peer: who, result }).await;
                    });
                    sessions.insert(peer, handle.abort_handle());
                } else {
                    conn.close(1u32.into(), b"unsupported");
                }
            }

            event = next_event(&mut topic) => {
                match event {
                    Some(Ok(Event::Received(message))) => {
                        if let Ok(Some(fresh)) = vault::load(p) {
                            match p2p::read_notice(&fresh, identity, &message.content) {
                                Ok(from) if from != identity.id() => {
                                    if let Some(peer) = peers.get_mut(&from) {
                                        peer.tries = 0;
                                        peer.next_at = tokio::time::Instant::now();
                                    }
                                    state::log_event(p, "gossip", "ok", "-", "-",
                                        &format!("peer={}", vault::short(&from)));
                                }
                                Ok(_) => {}
                                Err(e) => state::log_event(p, "gossip", "refused", "-", "-", &e.msg),
                            }
                        }
                    }
                    Some(Ok(Event::NeighborUp(id))) => {
                        // A member that comes back is due at once.
                        let id = id.to_z32();
                        if members.contains(&id) {
                            if let Some(peer) = peers.get_mut(&id) {
                                peer.tries = 0;
                                peer.next_at = tokio::time::Instant::now();
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        state::log_event(p, "gossip", "failed", "-", "-", &e.to_string());
                    }
                    None => {
                        // No topic: no notice can arrive, the catch-up rounds remain.
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
        if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
            break;
        }
    }
    for handle in sessions.values() {
        handle.abort();
    }
    let _ = gossip.shutdown().await;
    Ok(summary)
}

async fn subscribe(
    gossip: &Gossip,
    vault: &Vault,
    identity: &Identity,
) -> Result<GossipTopic, Fail> {
    let epoch_key = vault.epoch_key(identity)?;
    let topic = p2p::topic_id(&epoch_key);
    let bootstrap: Vec<iroh::EndpointId> = vault
        .members
        .iter()
        .filter(|m| m.id != identity.id())
        .filter_map(|m| iroh::PublicKey::from_z32(&m.id).ok())
        .collect();
    // Joining does not wait for a neighbour, so a device with no member online
    // still starts, and a later member reaches it through the same topic.
    gossip
        .subscribe_with_opts(topic, JoinOptions::with_bootstrap(bootstrap))
        .await
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot join the gossip topic: {e}")))
}

async fn next_event(topic: &mut Option<GossipTopic>) -> Option<Result<Event, iroh_gossip::Error>> {
    match topic {
        Some(topic) => topic.next().await,
        None => std::future::pending().await,
    }
}

async fn announce(p: &Paths, identity: &Identity, topic: &mut Option<GossipTopic>, digest: &str) {
    let Ok(Some(vault)) = vault::load(p) else {
        return;
    };
    let Ok(notice) = p2p::make_notice(&vault, identity, digest) else {
        return;
    };
    if let Some(topic) = topic.as_mut() {
        // Best effort: a neighbour is not required, the catch-up round covers it.
        let _ = topic.broadcast(notice.into()).await;
    }
}

/// One round over every member whose address is known.
async fn catch_up(
    p: &Paths,
    identity: &Identity,
    opts: &Options,
    summary: &mut Summary,
) -> Result<Summary, Fail> {
    let vault = vault::require(p)?;
    let peers = vault.peers(&identity.id());
    if peers.is_empty() {
        return Fail::err(EXIT_ERR, "no other member in this vault yet");
    }
    for (id, addrs) in peers {
        match p2p::sync_with(p, identity, &id, &addrs, opts.offline).await {
            Ok(report) => {
                summary.synced.push(id.clone());
                summary.applied.extend(report.applied.clone());
                println!(
                    "synced with {}: applied {} unchanged {} needed {} reused {} bytes {}",
                    vault::short(&id),
                    report.applied.len(),
                    report.unchanged.len(),
                    report.needed.len(),
                    report.reused.len(),
                    report.received
                );
                for warning in &report.warnings {
                    println!("  warn: {warning}");
                }
            }
            Err(e) => {
                summary.failed.push(id.clone());
                eprintln!("FAIL {}: {e}", vault::short(&id));
            }
        }
    }
    if !summary.synced.is_empty() {
        let _ = fs::remove_file(p.pending());
    }
    Ok(summary.clone())
}

// --- watching --------------------------------------------------------------

/// A cheap fingerprint of the watched state: the bytes of `registry.json` and
/// `agents.json`, plus path, size and modification time of every stored file.
pub fn state_fingerprint(p: &Paths) -> String {
    let mut hasher = blake3::Hasher::new();
    for path in [p.registry(), p.agents()] {
        hasher.update(path.to_string_lossy().as_bytes());
        match fs::read(&path) {
            Ok(bytes) => {
                hasher.update(&bytes);
            }
            Err(_) => {
                hasher.update(b"-");
            }
        }
    }
    let mut budget: u32 = 20_000;
    walk_fingerprint(&p.store(), &p.store(), &mut hasher, &mut budget);
    hasher.finalize().to_hex().to_string()
}

fn walk_fingerprint(dir: &Path, base: &Path, hasher: &mut blake3::Hasher, budget: &mut u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut list: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    list.sort();
    for path in list {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        hasher.update(
            path.strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .as_bytes(),
        );
        if meta.is_dir() {
            hasher.update(b"/");
            walk_fingerprint(&path, base, hasher, budget);
            continue;
        }
        hasher.update(&meta.len().to_le_bytes());
        if let Ok(changed) = meta.modified() {
            if let Ok(since) = changed.duration_since(UNIX_EPOCH) {
                hasher.update(&since.as_secs().to_le_bytes());
                hasher.update(&since.subsec_nanos().to_le_bytes());
            }
        }
    }
}

/// Short digest of the registry, for the notice.
fn registry_digest(p: &Paths) -> String {
    let mut hasher = blake3::Hasher::new();
    for path in [p.registry(), p.agents()] {
        hasher.update(&fs::read(path).unwrap_or_default());
    }
    hasher.finalize().to_hex().chars().take(32).collect()
}

fn pending_digest(p: &Paths) -> Option<String> {
    state::load_json(&p.pending(), Value::Null)
        .ok()
        .and_then(|v| v.get("digest").and_then(Value::as_str).map(str::to_string))
}

fn save_pending(p: &Paths, digest: &str) -> Result<(), Fail> {
    state::save_json(
        &p.pending(),
        &json!({"digest": digest, "at": now(), "state": "waiting for a member"}),
    )
}

fn write_info(p: &Paths, opts: &Options, vault: &Vault, peers: usize) -> Result<(), Fail> {
    state::save_json(
        &p.daemon_info(),
        &json!({
            "pid": std::process::id(),
            "heartbeat": now(),
            "started": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "offline": opts.offline,
            "interval": opts.interval.as_secs(),
            "watch_ms": opts.watch.as_millis() as u64,
            "vault": vault.vault_id,
            "epoch": vault.epoch,
            "peers": peers,
        }),
    )
}

/// What `daemon status` prints: the running daemon, if any.
pub fn status(p: &Paths) -> Result<Value, Fail> {
    let value = state::load_json(&p.daemon_info(), Value::Null)?;
    if value.is_null() {
        return Ok(json!({"running": false, "reason": "no daemon has run here"}));
    }
    let pid = value.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let alive = pid > 0 && Path::new(&format!("/proc/{pid}")).exists();
    Ok(json!({
        "running": alive,
        "pid": pid,
        "heartbeat": value.get("heartbeat").cloned().unwrap_or(Value::Null),
        "epoch": value.get("epoch").cloned().unwrap_or(Value::Null),
        "peers": value.get("peers").cloned().unwrap_or(Value::Null),
        "pending": pending_digest(p).is_some(),
    }))
}
