//! Direct device-to-device transport over iroh.
//!
//! Pairing: the device that holds the vault shows a one-time code that carries
//! its transport id, its addresses and a random token. The new device dials it,
//! proves the token and its identity, and receives the vault with one key slot
//! wrapped to its own key. Sync: two members exchange their vault documents
//! (unreadable wrapped slots only) and then their skills, sealed under the
//! epoch key. A device that is not a member gets a refusal and no data.

use crate::crypto::{self, Identity, Ticket};
use crate::skill;
use crate::state::{Fail, Paths, EXIT_ERR, EXIT_UNSAFE};
use crate::vault::{self, Member, Vault};
use iroh::endpoint::{presets, Connection, PortmapperConfig, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, TransportAddr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

macro_rules! from_transport {
    ($($t:ty),* $(,)?) => {
        $(impl From<$t> for Fail {
            fn from(e: $t) -> Self {
                Fail::new(EXIT_UNSAFE, format!("transport error: {e}"))
            }
        })*
    };
}
from_transport!(
    iroh::endpoint::WriteError,
    iroh::endpoint::ReadExactError,
    iroh::endpoint::ClosedStream,
    iroh::endpoint::ConnectionError,
    iroh::endpoint::ConnectError,
);

pub const PAIR_ALPN: &[u8] = b"skill-manager/pair/1";
pub const SYNC_ALPN: &[u8] = b"skill-manager/sync/2";
/// The gossip protocol the daemon uses for change notices.
pub const GOSSIP_ALPN: &[u8] = iroh_gossip::ALPN;
/// Largest frame either side accepts, before base64 growth.
const MAX_FRAME: u32 = 96 * 1024 * 1024;

fn offline_requested(flag: bool) -> bool {
    flag || std::env::var("SKILL_MANAGER_OFFLINE").is_ok_and(|v| v != "0")
}

/// Binds a transport. Offline mode uses no relay, no address lookup and a
/// loopback socket, so a test can run two peers with no network at all.
/// Binds the transport. In offline mode the loopback port is fixed per device, so a
/// port that a previous run is still releasing is retried for a moment instead of
/// failing the command.
pub async fn bind(p: &Paths, identity: &Identity, offline: bool) -> Result<Endpoint, Fail> {
    let started = std::time::Instant::now();
    loop {
        match bind_once(p, identity, offline).await {
            Ok(endpoint) => return Ok(endpoint),
            Err(e) => {
                let busy = e.msg.contains("cannot start transport");
                if !busy
                    || !offline_requested(offline)
                    || started.elapsed() > Duration::from_secs(5)
                {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Resolves member ids from the addresses the vault already holds, so a peer can
/// be dialled by its id alone without any public discovery service.
fn member_lookup(p: &Paths) -> iroh::address_lookup::memory::MemoryLookup {
    let lookup = iroh::address_lookup::memory::MemoryLookup::with_provenance("skill-manager-vault");
    if let Ok(Some(vault)) = vault::load(p) {
        for member in &vault.members {
            if let Ok(addr) = endpoint_addr(&member.id, &member.addr) {
                lookup.add_endpoint_info(addr);
            }
        }
    }
    lookup
}

async fn bind_once(p: &Paths, identity: &Identity, offline: bool) -> Result<Endpoint, Fail> {
    let builder = Endpoint::builder(presets::Minimal)
        .secret_key(identity.net.clone())
        .alpns(vec![
            PAIR_ALPN.to_vec(),
            SYNC_ALPN.to_vec(),
            GOSSIP_ALPN.to_vec(),
        ]);
    let builder = if offline_requested(offline) {
        // A fixed loopback port lets a peer dial this device directly in a later
        // run; without it every command would listen somewhere new.
        let port = offline_port(p);
        let builder = builder
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from(([127, 0, 0, 1], port)))
            .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot bind loopback: {e}")))?
            .address_lookup(member_lookup(p));
        builder
    } else {
        builder
            .relay_mode(iroh::endpoint::default_relay_mode())
            .address_lookup(iroh::address_lookup::PkarrPublisher::n0_dns())
            .address_lookup(iroh::address_lookup::PkarrResolver::n0_dns())
            .address_lookup(member_lookup(p))
    };
    let endpoint = builder
        .bind()
        .await
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot start transport: {e}")))?;
    if offline_requested(offline) {
        if let Some(addr) = endpoint.addr().ip_addrs().next() {
            save_offline_port(p, addr.port());
        }
    }
    Ok(endpoint)
}

/// The loopback port this device listens on in offline mode, `0` when unknown.
fn offline_port(p: &Paths) -> u16 {
    crate::state::load_json(&p.device(), json!({}))
        .ok()
        .and_then(|v| v.get("port").and_then(Value::as_u64))
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0)
}

fn save_offline_port(p: &Paths, port: u16) {
    let path = p.device();
    let mut value = crate::state::load_json(&path, json!({})).unwrap_or_else(|_| json!({}));
    if value.get("port").and_then(Value::as_u64) == Some(u64::from(port)) {
        return;
    }
    if let Some(map) = value.as_object_mut() {
        map.insert("port".into(), Value::from(port));
    }
    let _ = crate::state::save_json(&path, &value);
}

async fn write_frame(send: &mut SendStream, value: &Value) -> Result<(), Fail> {
    let body = serde_json::to_vec(value)?;
    if body.len() as u64 > MAX_FRAME as u64 {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: state to send is larger than the frame limit",
        );
    }
    send.write_all(&(body.len() as u32).to_be_bytes()).await?;
    send.write_all(&body).await?;
    Ok(())
}

async fn read_frame(recv: &mut RecvStream) -> Result<Value, Fail> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len);
    if len == 0 || len > MAX_FRAME {
        return Fail::err(EXIT_UNSAFE, "refused: peer sent an oversized frame");
    }
    let mut body = vec![0u8; len as usize];
    recv.read_exact(&mut body).await?;
    let value: Value = serde_json::from_slice(&body)?;
    Ok(value)
}

fn kind(value: &Value) -> &str {
    value.get("t").and_then(Value::as_str).unwrap_or("")
}

fn refusal(value: &Value) -> Option<String> {
    if kind(value) == "refuse" {
        Some(
            value
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("peer refused the request")
                .to_string(),
        )
    } else {
        None
    }
}

fn addresses(endpoint: &Endpoint) -> Vec<String> {
    endpoint.addr().ip_addrs().map(|a| a.to_string()).collect()
}

fn endpoint_addr(id: &str, addrs: &[String]) -> Result<EndpointAddr, Fail> {
    let key = PublicKey::from_z32(id)
        .map_err(|_| Fail::new(EXIT_UNSAFE, format!("not a device id: {id}")))?;
    let mut addr = EndpointAddr::new(key);
    for text in addrs {
        let parsed: SocketAddr = text
            .parse()
            .map_err(|_| Fail::new(EXIT_ERR, format!("not a socket address: {text}")))?;
        addr = addr.with_addrs([TransportAddr::Ip(parsed)]);
    }
    Ok(addr)
}

// --- pairing ---------------------------------------------------------------

pub struct PairOffer {
    pub ticket: String,
    token: [u8; 16],
    endpoint: Endpoint,
    vault: Vault,
    identity: Identity,
    p: Paths,
}

impl PairOffer {
    /// Waits for one device to join. The code works once and expires.
    pub async fn wait(mut self, wait: Duration) -> Result<Member, Fail> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let incoming = match tokio::time::timeout_at(deadline, self.endpoint.accept()).await {
                Ok(Some(incoming)) => incoming,
                Ok(None) => return Fail::err(EXIT_UNSAFE, "transport closed while waiting"),
                Err(_) => {
                    return Fail::err(EXIT_UNSAFE, "no device joined before the code expired")
                }
            };
            let result = tokio::time::timeout_at(deadline, self.handle(incoming)).await;
            match result {
                Ok(Ok(member)) => return Ok(member),
                Ok(Err(e)) => {
                    eprintln!("warn: one pairing attempt was refused: {e}");
                    continue;
                }
                Err(_) => return Fail::err(EXIT_UNSAFE, "the joining device stopped responding"),
            }
        }
    }

    async fn handle(&mut self, incoming: iroh::endpoint::Incoming) -> Result<Member, Fail> {
        let conn = incoming
            .accept()
            .map_err(|e| Fail::new(EXIT_UNSAFE, format!("pairing handshake failed: {e}")))?
            .await
            .map_err(|e| Fail::new(EXIT_UNSAFE, format!("pairing handshake failed: {e}")))?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let hello = read_frame(&mut recv).await?;
        if let Some(reason) = refusal(&hello) {
            return Fail::err(EXIT_UNSAFE, reason);
        }
        if kind(&hello) != "pair_hello" {
            return Fail::err(EXIT_UNSAFE, "refused: unexpected pairing message");
        }
        let token = hello
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let same = data_encoding::HEXLOWER
            .decode(token.as_bytes())
            .map(|t| t.len() == self.token.len() && t == self.token)
            .unwrap_or(false);
        if !same {
            let msg = "the pairing code is wrong or already used";
            let _ = write_frame(&mut send, &json!({"t": "refuse", "reason": msg})).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            return Fail::err(EXIT_UNSAFE, msg);
        }
        let kem_bytes =
            crypto::unb64(hello.get("kem").and_then(Value::as_str).unwrap_or_default())?;
        let kem: [u8; 32] = kem_bytes.as_slice().try_into().map_err(|_| {
            Fail::new(
                EXIT_UNSAFE,
                "refused: the joining device sent no usable key",
            )
        })?;
        let sig = crypto::unb64(hello.get("sig").and_then(Value::as_str).unwrap_or_default())?;
        let peer = conn.remote_id();
        if !crypto::verify_pair(&peer, &self.token, &kem, &sig) {
            let msg = "refused: the joining device did not prove its key";
            let _ = write_frame(&mut send, &json!({"t": "refuse", "reason": msg})).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            return Fail::err(EXIT_UNSAFE, msg);
        }
        let name = hello
            .get("name")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(64).collect::<String>())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| vault::short(&peer.to_z32()));
        let peer_addrs: Vec<String> = hello
            .get("addr")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let id = peer.to_z32();
        self.vault.add_member(&self.identity, &id, &kem, &name)?;
        self.vault.remember_addr(&id, peer_addrs);
        vault::save(&self.p, &mut self.vault, &self.identity)?;
        let member = self
            .vault
            .member(&id)
            .cloned()
            .ok_or_else(|| Fail::new(EXIT_UNSAFE, "member vanished"))?;
        let reply = json!({
            "t": "pair_accept",
            "vault": serde_json::to_value(&self.vault)?,
            "self": { "id": self.identity.id(), "addr": addresses(&self.endpoint) },
        });
        write_frame(&mut send, &reply).await?;
        send.finish()?;
        // Wait briefly for the peer's close so the last frame is not cut off, but
        // never hang on it.
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        crate::state::log_event(&self.p, "pair", "ok", &name, "-", &vault::short(&id));
        Ok(member)
    }
}

/// Starts a pairing window: returns the code to show and a handle to wait on.
pub async fn pair_offer(
    p: &Paths,
    identity: &Identity,
    offline: bool,
    _name: Option<&str>,
) -> Result<PairOffer, Fail> {
    let vault = vault::require(p)?;
    let endpoint = bind(p, identity, offline).await?;
    let token: [u8; 16] = crypto::random()?;
    let ticket = Ticket {
        v: 1,
        id: identity.id(),
        // Online, the transport finds the peer by id; offline it needs addresses.
        addrs: if offline_requested(offline) {
            addresses(&endpoint)
        } else {
            Vec::new()
        },
        token: data_encoding::HEXLOWER.encode(&token),
    };
    Ok(PairOffer {
        ticket: ticket.encode(),
        token,
        endpoint,
        vault,
        identity: identity.clone(),
        p: p.clone(),
    })
}

/// Joins a vault from a code: stores the vault and this device's key slot.
pub async fn pair_join(
    p: &Paths,
    identity: &Identity,
    code: &str,
    offline: bool,
    device_name: Option<&str>,
) -> Result<String, Fail> {
    let ticket = Ticket::decode(code)?;
    let token = ticket.token_bytes()?;
    let endpoint = bind(p, identity, offline).await?;
    let addr = endpoint_addr(&ticket.id, &ticket.addrs)?;
    let conn = tokio::time::timeout(Duration::from_secs(30), endpoint.connect(addr, PAIR_ALPN))
        .await
        .map_err(|_| Fail::new(EXIT_UNSAFE, "the other device did not answer"))?
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot reach the other device: {e}")))?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let kem = identity.kem_public;
    let hello = json!({
        "t": "pair_hello",
        "v": 1,
        "token": data_encoding::HEXLOWER.encode(&token),
        "kem": crypto::b64(&kem),
        "sig": crypto::b64(&identity.sign_pair(&token, &kem)),
        "name": device_name.unwrap_or_default(),
        "addr": addresses(&endpoint),
    });
    write_frame(&mut send, &hello).await?;
    send.finish()?;
    let reply = read_frame(&mut recv).await?;
    if let Some(reason) = refusal(&reply) {
        return Fail::err(EXIT_UNSAFE, reason);
    }
    if kind(&reply) != "pair_accept" {
        return Fail::err(EXIT_UNSAFE, "refused: unexpected pairing answer");
    }
    let mut vault: Vault = serde_json::from_value(
        reply
            .get("vault")
            .cloned()
            .ok_or_else(|| Fail::new(EXIT_UNSAFE, "refused: no vault in the answer"))?,
    )
    .map_err(|e| Fail::new(EXIT_UNSAFE, format!("refused: unreadable vault: {e}")))?;
    if !vault.is_member(&identity.id()) {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: the other device did not admit this one",
        );
    }
    // The slot must unwrap now, or the vault is useless and must not be stored.
    vault.epoch_key(identity)?;
    vault::save(p, &mut vault, identity)?;
    let host_addrs: Vec<String> = reply
        .get("self")
        .and_then(|s| s.get("addr"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if let Some(host) = reply
        .get("self")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
    {
        vault.remember_addr(host, host_addrs);
        vault::save(p, &mut vault, identity)?;
    }
    let name = device_name
        .map(str::to_string)
        .unwrap_or_else(|| vault::short_id(identity));
    vault::save_device_name(p, identity, &name)?;
    let vault_id = vault.vault_id.clone();
    crate::state::log_event(
        p,
        "join",
        "ok",
        &vault_id,
        "-",
        &vault::short(&identity.id()),
    );
    conn.close(0u32.into(), b"done");
    Ok(vault_id)
}

// --- catalog ---------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Catalog {
    pub registry: Value,
    /// skill -> relative path -> base64 content.
    pub files: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub applied: Vec<String>,
    pub unchanged: Vec<String>,
    pub warnings: Vec<String>,
    /// Skills whose content this device asked the peer for.
    pub needed: Vec<String>,
    /// Files taken from the local store instead of being transferred.
    pub reused: Vec<String>,
    /// Skill content bytes received.
    pub received: u64,
}

pub fn build_catalog(p: &Paths) -> Result<(Catalog, Vec<String>), Fail> {
    let (registry, _agents) = crate::state::load_state(p)?;
    let mut catalog = Catalog {
        registry: crate::state::empty_registry(),
        files: BTreeMap::new(),
    };
    let mut warnings = Vec::new();
    if let Some(skills) = registry.get("skills").and_then(Value::as_object) {
        for (name, entry) in skills {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if let Err(e) = skill::verify_skill(p, name, entry) {
                warnings.push(format!("not sent: {name}: {e}"));
                continue;
            }
            let dir = p.store().join(name);
            let mut files = BTreeMap::new();
            for rel in skill::files_of(entry).keys() {
                let path = dir.join(rel);
                let bytes = std::fs::read(&path)?;
                files.insert(rel.clone(), crypto::b64(&bytes));
            }
            if let Some(skills) = catalog
                .registry
                .get_mut("skills")
                .and_then(Value::as_object_mut)
            {
                skills.insert(name.clone(), Value::Object(entry.clone()));
            }
            catalog.files.insert(name.clone(), files);
        }
    }
    Ok((catalog, warnings))
}

fn entry_digest_ok(
    name: &str,
    entry: &Map<String, Value>,
    files: Option<&BTreeMap<String, String>>,
) -> bool {
    if entry.get("name").and_then(Value::as_str) != Some(name) || !skill::valid_name(name) {
        return false;
    }
    let pinned = skill::files_of(entry);
    let Some(files) = files else { return false };
    let mut found = BTreeMap::new();
    for (rel, body) in files {
        if skill::check_rel(rel).is_err() {
            return false;
        }
        let Ok(bytes) = crypto::unb64(body) else {
            return false;
        };
        found.insert(rel.clone(), sha256_hex(&bytes));
    }
    if found.keys().ne(pinned.keys()) {
        return false;
    }
    for (rel, sum) in &found {
        if pinned.get(rel) != Some(sum) {
            return false;
        }
    }
    skill::combined_digest(&found)
        == entry
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

fn timestamp(entry: &Map<String, Value>) -> &str {
    entry
        .get("updated_at")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn digest_of(entry: &Map<String, Value>) -> &str {
    entry
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Entries are only usable when their shape is sound: a name that matches the
/// key, a digest, and relative paths with 64-character SHA-256 pins.
fn entry_shape_ok(name: &str, entry: &Map<String, Value>) -> bool {
    if entry.get("name").and_then(Value::as_str) != Some(name) || !skill::valid_name(name) {
        return false;
    }
    let digest = digest_of(entry);
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let pinned = skill::files_of(entry);
    if pinned.is_empty() {
        return false;
    }
    pinned.iter().all(|(rel, sum)| {
        skill::check_rel(rel).is_ok()
            && sum.len() == 64
            && sum.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// The registry without content: what one device tells the other it holds.
fn index_of(catalog: &Catalog) -> Value {
    json!({ "version": 2, "registry": catalog.registry })
}

fn skills_of(value: &Value) -> Map<String, Value> {
    value
        .get("skills")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn index_skills(index: &Value) -> Map<String, Value> {
    let registry = index.get("registry").unwrap_or(index);
    skills_of(registry)
}

/// Skills the receiver needs from the sender: absent locally, or a different
/// digest than the receiver's own valid entry.
fn wanted_names(sender: &Value, receiver: &Value) -> Vec<String> {
    let mine = index_skills(receiver);
    let mut wanted = Vec::new();
    for (name, entry) in index_skills(sender) {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if !entry_shape_ok(&name, entry) {
            continue;
        }
        let same = mine
            .get(&name)
            .and_then(Value::as_object)
            .filter(|e| entry_shape_ok(&name, e))
            .is_some_and(|e| digest_of(e) == digest_of(entry));
        if !same {
            wanted.push(name);
        }
    }
    wanted.sort();
    wanted
}

/// Only the files the peer does not already hold under the same path and hash.
fn pack(catalog: &Catalog, wanted: &[String], peer_index: &Value) -> (Map<String, Value>, u64) {
    let peer = index_skills(peer_index);
    let mut out = Map::new();
    let mut bytes = 0u64;
    for name in wanted {
        let Some(files) = catalog.files.get(name) else {
            continue;
        };
        let theirs = peer.get(name).and_then(Value::as_object);
        let mut send = Map::new();
        for (rel, body) in files {
            let same = theirs
                .map(skill::files_of)
                .and_then(|p| p.get(rel).cloned())
                .is_some_and(|sum| sum == sha256_hex(&crypto::unb64(body).unwrap_or_default()));
            if same {
                continue;
            }
            bytes += crypto::unb64(body).map(|b| b.len() as u64).unwrap_or(0);
            send.insert(rel.clone(), Value::from(body.clone()));
        }
        if !send.is_empty() {
            out.insert(name.clone(), Value::Object(send));
        }
    }
    (out, bytes)
}

fn conflict_name(name: &str, digest: &str) -> String {
    let mut base: String = name.chars().take(42).collect();
    while base.ends_with('-') {
        base.pop();
    }
    format!(
        "{base}-conflict-{}",
        digest.chars().take(8).collect::<String>()
    )
}

/// Picks the version that wins. A `prev` pointer records the version an edit was
/// made from, so an ordinary update follows its predecessor with no conflict.
/// Anything else that differs is treated as a concurrent change: the winner is
/// chosen deterministically, and both devices keep the other version too.
fn pick(local: &Map<String, Value>, remote: &Map<String, Value>) -> (bool, bool) {
    let (l_digest, r_digest) = (digest_of(local), digest_of(remote));
    let l_prev = local
        .get("prev")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let r_prev = remote
        .get("prev")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if l_digest == r_digest {
        return (false, false);
    }
    if r_prev == l_digest && l_prev != r_digest {
        return (true, false);
    }
    if l_prev == r_digest && r_prev != l_digest {
        return (false, false);
    }
    let (l_at, r_at) = (timestamp(local), timestamp(remote));
    let remote_wins = if r_at != l_at {
        r_at > l_at
    } else {
        r_digest > l_digest
    };
    (remote_wins, true)
}

/// Deterministic merge. Both members run it on the same two catalogs, so both
/// arrive at the same result whatever order their data arrives in.
pub fn merge(local: &Catalog, remote: &Catalog) -> (Catalog, Report) {
    let mut report = Report::default();
    let mut out = Catalog {
        registry: crate::state::empty_registry(),
        files: BTreeMap::new(),
    };
    let local_skills = skills_of(&local.registry);
    let remote_skills = skills_of(&remote.registry);
    let names: BTreeSet<&String> = local_skills.keys().chain(remote_skills.keys()).collect();
    let mut skills = Map::new();
    for name in names {
        let l = local_skills.get(name).and_then(Value::as_object).cloned();
        let r = remote_skills.get(name).and_then(Value::as_object).cloned();
        let l_ok = l
            .as_ref()
            .map(|e| entry_digest_ok(name, e, local.files.get(name)))
            .unwrap_or(false);
        let r_ok = r
            .as_ref()
            .map(|e| entry_digest_ok(name, e, remote.files.get(name)))
            .unwrap_or(false);
        let (winner, files, conflict) = match (l, r) {
            (Some(l), Some(r)) => {
                if !l_ok && !r_ok {
                    report
                        .warnings
                        .push(format!("dropped: {name}: content does not match its pins"));
                    continue;
                }
                if !l_ok {
                    (r.clone(), remote.files.get(name), false)
                } else if !r_ok {
                    (l.clone(), local.files.get(name), false)
                } else {
                    let (remote_wins, concurrent) = pick(&l, &r);
                    if remote_wins {
                        (r.clone(), remote.files.get(name), concurrent)
                    } else {
                        (l.clone(), local.files.get(name), concurrent)
                    }
                }
            }
            (Some(l), None) => {
                if !l_ok {
                    report
                        .warnings
                        .push(format!("dropped: {name}: content does not match its pins"));
                    continue;
                }
                (l, local.files.get(name), false)
            }
            (None, Some(r)) => {
                if !r_ok {
                    report
                        .warnings
                        .push(format!("dropped: {name}: content does not match its pins"));
                    continue;
                }
                (r, remote.files.get(name), false)
            }
            (None, None) => continue,
        };
        let Some(files) = files else {
            report
                .warnings
                .push(format!("dropped: {name}: no content for it"));
            continue;
        };
        out.files.insert(name.clone(), files.clone());
        if conflict {
            let (l, r) = (
                local_skills.get(name).and_then(Value::as_object),
                remote_skills.get(name).and_then(Value::as_object),
            );
            let (loser, loser_files, loser_from_remote) =
                if digest_of(&winner) == l.map(digest_of).unwrap_or_default() {
                    (r, remote.files.get(name), true)
                } else {
                    (l, local.files.get(name), false)
                };
            let loser_digest = loser.map(digest_of).unwrap_or_default().to_string();
            let kept = loser
                .filter(|e| entry_digest_ok(name, e, loser_files))
                .map(|e| {
                    let other = conflict_name(name, &loser_digest);
                    (other, e.clone())
                });
            match kept {
                Some((other, mut entry)) if !out.files.contains_key(&other) => {
                    // Rename first: the shape check compares the entry with its key.
                    entry.insert("name".into(), Value::from(other.clone()));
                    if entry_shape_ok(&other, &entry) {
                        entry.insert("conflict_of".into(), Value::from(name.clone()));
                        if let Some(files) = loser_files {
                            out.files.insert(other.clone(), files.clone());
                        }
                        skills.insert(other.clone(), Value::Object(entry));
                        report.warnings.push(format!(
                            "conflict on {name}: kept both versions, the other one as {other}"
                        ));
                    } else {
                        report.warnings.push(format!(
                            "conflict on {name}: kept the newer version; the other one could not be kept"
                        ));
                    }
                }
                _ => report.warnings.push(format!(
                    "conflict on {name}: kept the newer version; the other one could not be kept"
                )),
            }
            let _ = loser_from_remote;
        }
        skills.insert(name.clone(), Value::Object(winner));
    }
    if let Some(m) = out.registry.as_object_mut() {
        m.insert("skills".into(), Value::Object(skills));
    }
    (out, report)
}

/// Turns the peer's index and the content it sent into a full catalog, reusing a
/// local file when its bytes already match the pin. Anything that cannot be
/// completed or checked is dropped and reported, never written.
fn absorb(
    p: &Paths,
    local: &Catalog,
    index: &Value,
    blobs: &Value,
    report: &mut Report,
) -> Catalog {
    let mut remote = Catalog {
        registry: crate::state::empty_registry(),
        files: BTreeMap::new(),
    };
    let sent = blobs.as_object();
    let mut skills = Map::new();
    for (name, entry) in index_skills(index) {
        let Some(entry) = entry.as_object().cloned() else {
            continue;
        };
        if !entry_shape_ok(&name, &entry) {
            report
                .warnings
                .push(format!("dropped: {name}: unusable entry from the peer"));
            continue;
        }
        let pinned = skill::files_of(&entry);
        let mine = local
            .registry
            .get("skills")
            .and_then(|s| s.get(&name))
            .and_then(Value::as_object);
        let same = mine
            .filter(|e| entry_digest_ok(&name, e, local.files.get(&name)))
            .is_some_and(|e| digest_of(e) == digest_of(&entry));
        let mut files = BTreeMap::new();
        let mut missing = None;
        for (rel, sum) in &pinned {
            if same {
                if let Some(body) = local.files.get(&name).and_then(|f| f.get(rel)) {
                    files.insert(rel.clone(), body.clone());
                    continue;
                }
            }
            let from_blob = sent
                .and_then(|s| s.get(&name))
                .and_then(Value::as_object)
                .and_then(|s| s.get(rel))
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(body) = from_blob {
                if crypto::unb64(&body)
                    .map(|b| sha256_hex(&b) == *sum)
                    .unwrap_or(false)
                {
                    files.insert(rel.clone(), body);
                    continue;
                }
                missing = Some(format!("{rel} does not match its pin"));
                break;
            }
            let local_path = p.store().join(&name).join(rel);
            match std::fs::read(&local_path) {
                Ok(bytes) if sha256_hex(&bytes) == *sum => {
                    files.insert(rel.clone(), crypto::b64(&bytes));
                    report.reused.push(format!("{name}/{rel}"));
                }
                _ => {
                    missing = Some(format!("{rel} was not sent and is not here"));
                    break;
                }
            }
        }
        if let Some(reason) = missing {
            report
                .warnings
                .push(format!("not written: {name}: {reason}"));
            continue;
        }
        if !entry_digest_ok(&name, &entry, Some(&files)) {
            report.warnings.push(format!(
                "not written: {name}: content does not match its pins"
            ));
            continue;
        }
        remote.files.insert(name.clone(), files);
        skills.insert(name.clone(), Value::Object(entry));
    }
    if let Some(m) = remote.registry.as_object_mut() {
        m.insert("skills".into(), Value::Object(skills));
    }
    remote
}

/// Writes the merged catalog, but only content that matches its pins. A skill
/// that arrived or changed by sync is written but not allowed for any agent
/// until someone here runs `allow` again.
pub fn apply(p: &Paths, merged: &Catalog, report: &mut Report) -> Result<(), Fail> {
    crate::state::with_lock(p, || {
        // The session began with older state: fold in whatever changed here
        // meanwhile, so a local edit made during a sync is never overwritten.
        let (fresh, warnings) = build_catalog(p)?;
        for warning in warnings {
            report.warnings.push(warning);
        }
        let (merged, merge_report) = merge(&fresh, merged);
        fold_report(report, merge_report);
        apply_locked(p, &merged, report)
    })
}

fn apply_locked(p: &Paths, merged: &Catalog, report: &mut Report) -> Result<(), Fail> {
    let (mut registry, mut agents) = crate::state::load_state(p)?;
    let mut stored: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for (name, entry) in skills_of(&merged.registry) {
        if let Some(obj) = entry.as_object() {
            stored.insert(name, obj.clone());
        }
    }
    if let Some(m) = registry.as_object_mut() {
        m.insert("skills".into(), Value::Object(Map::new()));
    }
    std::fs::create_dir_all(p.store())?;
    let mut changed: Vec<String> = Vec::new();
    // What the folder held before this change: a copy of that version is what a
    // revocation may remove, never a copy someone edited.
    let mut previous: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (name, entry) in &stored {
        let Some(files) = merged.files.get(name) else {
            continue;
        };
        let digest = digest_of(entry);
        if !entry_digest_ok(name, entry, Some(files)) {
            report.warnings.push(format!(
                "not written: {name}: content does not match its pins"
            ));
            continue;
        }
        let current = crate::state::load_state(p)?
            .0
            .get("skills")
            .and_then(|s| s.get(name))
            .and_then(Value::as_object)
            .cloned();
        let same = current.as_ref().is_some_and(|c| {
            c.get("digest").and_then(Value::as_str) == Some(digest)
                && skill::verify_skill(p, name, c).is_ok()
        });
        if same {
            report.unchanged.push(name.clone());
        } else {
            if let Some(c) = &current {
                previous.insert(name.clone(), skill::files_of(c));
            }
            let tmp = p
                .store()
                .join(format!(".{name}.sync-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp)?;
            let mut written = BTreeMap::new();
            let mut failure = None;
            for (rel, body) in files {
                if let Err(e) = skill::check_rel(rel) {
                    failure = Some(e);
                    break;
                }
                let bytes = crypto::unb64(body)?;
                let path = tmp.join(rel);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if let Err(e) = std::fs::write(&path, &bytes) {
                    failure = Some(Fail::new(EXIT_UNSAFE, e.to_string()));
                    break;
                }
                written.insert(rel.clone(), sha256_hex(&bytes));
            }
            let verified = failure.is_none()
                && written == skill::files_of(entry)
                && skill::combined_digest(&written) == digest;
            if !verified {
                let _ = std::fs::remove_dir_all(&tmp);
                if let Some(e) = failure {
                    report.warnings.push(format!("not written: {name}: {e}"));
                } else {
                    report.warnings.push(format!(
                        "not written: {name}: content does not match its pins"
                    ));
                }
                continue;
            }
            let dest = p.store().join(name);
            crate::skill::remove_dir_if_exists(&dest);
            std::fs::rename(&tmp, &dest)?;
            report.applied.push(name.clone());
            changed.push(name.clone());
        }
        if let Some(skills) = registry.get_mut("skills").and_then(Value::as_object_mut) {
            skills.insert(name.clone(), Value::Object(entry.clone()));
        }
    }
    crate::state::save_json(&p.registry(), &registry)?;
    // A change that came from a peer is not an approval here: drop the
    // allowances for it, and with them the copies that still match the old pin.
    for name in &changed {
        let entry = stored.get(name).cloned().unwrap_or_default();
        let old = previous
            .get(name)
            .cloned()
            .unwrap_or_else(|| skill::files_of(&entry));
        let (removed, kept) = skill::drop_targets(&mut agents, name, &old, None);
        if !removed.is_empty() || !kept.is_empty() {
            report.warnings.push(format!(
                "needs local approval again: {name} (run 'skill-manager allow <agent> {name}')"
            ));
            crate::state::log_event(p, "sync-approval", "revoked", name, "-", "-");
        }
    }
    if !changed.is_empty() {
        crate::state::save_json(&p.agents(), &agents)?;
    }
    for name in &report.applied {
        crate::state::log_event(
            p,
            "peer-sync",
            "ok",
            name,
            "-",
            "pulled from a member device",
        );
    }
    Ok(())
}

// --- sync ------------------------------------------------------------------

/// Where to reach a member: `id`, or `id@addr[,addr]`.
pub fn parse_peer(text: &str) -> Result<(String, Vec<String>), Fail> {
    let (id, addrs) = match text.split_once('@') {
        Some((id, rest)) => (
            id.trim().to_string(),
            rest.split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect(),
        ),
        None => (text.trim().to_string(), Vec::new()),
    };
    PublicKey::from_z32(&id).map_err(|_| Fail::new(EXIT_ERR, format!("not a device id: {id}")))?;
    Ok((id, addrs))
}

/// Seals one frame body under the vault epoch key, so a non-member that could
/// observe the connection still cannot read the registry or the content.
fn seal_value(vault: &Vault, identity: &Identity, value: &Value) -> Result<String, Fail> {
    let epoch_key = vault.epoch_key(identity)?;
    let body = serde_json::to_vec(value)?;
    let sealed = crypto::seal_epoch(&epoch_key, &body, vault.vault_id.as_bytes())?;
    Ok(crypto::b64(&sealed))
}

fn open_value(vault: &Vault, identity: &Identity, text: &str) -> Result<Value, Fail> {
    let raw = crypto::unb64(text)?;
    let epoch_key = vault.epoch_key(identity)?;
    let body = crypto::open_epoch(&epoch_key, &raw, vault.vault_id.as_bytes())?;
    serde_json::from_slice(&body)
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("unreadable peer state: {e}")))
}

/// Takes the newer vault from the peer, or merges members at the same epoch. A
/// device that the local vault knows as removed never comes back this way.
fn adopt_vault(p: &Paths, identity: &Identity, remote: &Vault) -> Result<Vault, Fail> {
    // Re-read and write under the state lock: a `devices remove` that ran while
    // this session was open must never be undone by a stale copy.
    let _lock = crate::state::lock(p)?;
    let local = vault::require(p)?;
    if remote.vault_id != local.vault_id {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: the peer belongs to a different vault",
        );
    }
    if remote.is_revoked(&identity.id()) || local.is_revoked(&identity.id()) {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: this device was removed from the vault",
        );
    }
    // A vault document is only an offer. It is taken only when a device this one
    // already trusts signed it, so a stranger cannot write itself into the vault.
    let trusted = remote.signature_ok()
        && local.is_member(&remote.signed_by)
        && !local.is_revoked(&remote.signed_by);
    let mut result = local.clone();
    if remote.epoch > local.epoch && trusted {
        result = remote.clone();
        result.epoch_key(identity)?;
    } else if remote.epoch == local.epoch && trusted {
        for member in &remote.members {
            // A removed device stays removed, whatever a stale copy claims.
            if result.member(&member.id).is_none() && !result.is_revoked(&member.id) {
                result.members.push(member.clone());
            }
        }
        for gone in &remote.revoked {
            if !result.is_revoked(&gone.id) {
                result.revoked.push(gone.clone());
            }
        }
        let epoch_key = result.epoch_key(identity)?;
        result.fill_slots(&epoch_key)?;
        result.sign(identity)?;
    }
    vault::save(p, &mut result, identity)?;
    Ok(result)
}

async fn require_membership(vault: &Vault, peer: &PublicKey) -> Result<(), Fail> {
    let id = peer.to_z32();
    if vault.is_revoked(&id) {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: this device was removed from the vault",
        );
    }
    if !vault.is_member(&id) {
        return Fail::err(EXIT_UNSAFE, "refused: this device is not authorized");
    }
    Ok(())
}

fn hello(vault: &Vault, identity: &Identity) -> Value {
    json!({
        "t": "sync_hello",
        "v": 2,
        "vault": serde_json::to_value(vault).unwrap_or(Value::Null),
        "id": identity.id(),
    })
}

/// Reads the vault again right before writing: a removal that happened while the
/// session was open must stop it before any new data lands.
fn check_peer_current(p: &Paths, peer: &PublicKey) -> Result<(), Fail> {
    let vault = vault::require(p)?;
    if vault.is_revoked(&peer.to_z32()) {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: this device was removed from the vault",
        );
    }
    if !vault.is_member(&peer.to_z32()) {
        return Fail::err(EXIT_UNSAFE, "refused: this device is not authorized");
    }
    Ok(())
}

fn blob_bytes(files: &Value) -> u64 {
    files
        .as_object()
        .map(|skills| {
            skills
                .values()
                .filter_map(Value::as_object)
                .flat_map(|f| f.values())
                .filter_map(Value::as_str)
                .map(|body| crypto::unb64(body).map(|b| b.len() as u64).unwrap_or(0))
                .sum()
        })
        .unwrap_or(0)
}

/// The frame that carries content: `{"t": "sync_blobs", "files": {...}}`.
fn blobs_frame(files: Map<String, Value>) -> Value {
    json!({ "t": "sync_blobs", "files": Value::Object(files) })
}

fn frame_index(frame: &Value, vault: &Vault, identity: &Identity) -> Result<Value, Fail> {
    if kind(frame) != "sync_index" {
        return Fail::err(EXIT_UNSAFE, "refused: unexpected answer from the peer");
    }
    let sealed = frame
        .get("sealed")
        .and_then(Value::as_str)
        .unwrap_or_default();
    open_value(vault, identity, sealed)
}

fn frame_blobs(frame: &Value, vault: &Vault, identity: &Identity) -> Result<Value, Fail> {
    if kind(frame) != "sync_blobs" {
        return Fail::err(EXIT_UNSAFE, "refused: unexpected answer from the peer");
    }
    let sealed = frame
        .get("sealed")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(open_value(vault, identity, sealed)?
        .get("files")
        .cloned()
        .unwrap_or_else(|| json!({})))
}

fn fold_report(report: &mut Report, merge_report: Report) {
    report.warnings.extend(merge_report.warnings);
    report.applied.extend(merge_report.applied);
    report.unchanged.extend(merge_report.unchanged);
}

/// Dialer: exchanges state with one member and applies the merge.
pub async fn sync_with(
    p: &Paths,
    identity: &Identity,
    who: &str,
    addrs: &[String],
    offline: bool,
) -> Result<Report, Fail> {
    let endpoint = bind(p, identity, offline).await?;
    sync_over(p, identity, &endpoint, who, addrs).await
}

/// Dialer on an endpoint that already listens: the daemon reuses its own, so two
/// devices on one machine never fight over the same loopback port.
pub async fn sync_over(
    p: &Paths,
    identity: &Identity,
    endpoint: &Endpoint,
    who: &str,
    addrs: &[String],
) -> Result<Report, Fail> {
    let vault = vault::require(p)?;
    let member = vault.member(who).cloned().ok_or_else(|| {
        Fail::new(
            EXIT_UNSAFE,
            "refused: this device is not a member of the vault",
        )
    })?;
    let addrs = if addrs.is_empty() {
        member.addr.clone()
    } else {
        addrs.to_vec()
    };
    if addrs.is_empty() {
        return Fail::err(
            EXIT_ERR,
            "no address known for this device; pair it again or give id@host:port",
        );
    }
    let addr = endpoint_addr(who, &addrs)?;
    let conn = tokio::time::timeout(Duration::from_secs(30), endpoint.connect(addr, SYNC_ALPN))
        .await
        .map_err(|_| Fail::new(EXIT_UNSAFE, "the other device did not answer"))?
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("cannot reach the other device: {e}")))?;
    let peer = conn.remote_id();
    let (mut send, mut recv) = conn.open_bi().await?;
    write_frame(&mut send, &hello(&vault, identity)).await?;
    let answer = read_frame(&mut recv).await?;
    if let Some(reason) = refusal(&answer) {
        return Fail::err(EXIT_UNSAFE, reason);
    }
    if kind(&answer) != "sync_vault" {
        return Fail::err(EXIT_UNSAFE, "refused: unexpected answer from the peer");
    }
    let remote: Vault = serde_json::from_value(
        answer
            .get("vault")
            .cloned()
            .ok_or_else(|| Fail::new(EXIT_UNSAFE, "refused: no vault from the peer"))?,
    )
    .map_err(|e| Fail::new(EXIT_UNSAFE, format!("refused: unreadable vault: {e}")))?;
    let vault = adopt_vault(p, identity, &remote)?;
    require_membership(&vault, &peer).await?;

    // 1. Indexes: registry entries only, no content.
    let (catalog, warnings) = build_catalog(p)?;
    let my_index = index_of(&catalog);
    write_frame(
        &mut send,
        &json!({"t": "sync_index", "sealed": seal_value(&vault, identity, &my_index)?}),
    )
    .await?;
    let peer_index = frame_index(&read_frame(&mut recv).await?, &vault, identity)?;

    // 2. Only the content the other side lacks, file by file.
    let they_need = wanted_names(&my_index, &peer_index);
    let my_needs = wanted_names(&peer_index, &my_index);
    let (files, _) = pack(&catalog, &they_need, &peer_index);
    let body = blobs_frame(files);
    write_frame(
        &mut send,
        &json!({"t": "sync_blobs", "sealed": seal_value(&vault, identity, &body)?}),
    )
    .await?;
    let blobs = frame_blobs(&read_frame(&mut recv).await?, &vault, identity)?;

    let mut report = Report {
        needed: my_needs,
        warnings,
        received: blob_bytes(&blobs),
        ..Report::default()
    };
    let remote_catalog = absorb(p, &catalog, &peer_index, &blobs, &mut report);
    check_peer_current(p, &peer)?;
    let (merged, merge_report) = merge(&catalog, &remote_catalog);
    fold_report(&mut report, merge_report);
    apply(p, &merged, &mut report)?;
    write_frame(&mut send, &json!({"t": "sync_done"})).await?;
    send.finish()?;
    let final_word = read_frame(&mut recv).await?;
    if let Some(reason) = refusal(&final_word) {
        return Fail::err(EXIT_UNSAFE, reason);
    }
    // Read the vault again under the lock: this session started with an older
    // copy, and writing that back would undo a removal made meanwhile.
    vault::remember_peer(p, identity, &peer.to_z32(), addrs.to_vec())?;
    crate::state::log_event(
        p,
        "peer-sync",
        "ok",
        "-",
        "-",
        &vault::short(&peer.to_z32()),
    );
    conn.close(0u32.into(), b"done");
    Ok(report)
}

/// Responder: serves one sync session per connecting member until the deadline.
pub async fn serve(
    p: &Paths,
    identity: &Identity,
    offline: bool,
    wait: Duration,
) -> Result<Vec<Report>, Fail> {
    let endpoint = bind(p, identity, offline).await?;
    for addr in endpoint.addr().ip_addrs() {
        println!("listening at {}@{addr}", identity.id());
    }
    let deadline = tokio::time::Instant::now() + wait;
    let mut reports = Vec::new();
    loop {
        let incoming = match tokio::time::timeout_at(deadline, endpoint.accept()).await {
            Ok(Some(incoming)) => incoming,
            Ok(None) => break,
            Err(_) => break,
        };
        match handle_sync(p, identity, incoming).await {
            Ok(report) => reports.push(report),
            Err(e) => eprintln!("warn: one sync session ended: {e}"),
        }
    }
    Ok(reports)
}

async fn handle_sync(
    p: &Paths,
    identity: &Identity,
    incoming: iroh::endpoint::Incoming,
) -> Result<Report, Fail> {
    let conn: Connection = incoming
        .accept()
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("sync handshake failed: {e}")))?
        .await
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("sync handshake failed: {e}")))?;
    handle_connection(p, identity, conn).await
}

/// Answers one sync session on an accepted connection. The daemon calls this
/// directly for its accept loop.
pub async fn handle_connection(
    p: &Paths,
    identity: &Identity,
    conn: Connection,
) -> Result<Report, Fail> {
    vault::require(p)?;
    let peer = conn.remote_id();
    let (mut send, mut recv) = conn.accept_bi().await?;
    let hello = read_frame(&mut recv).await?;
    if kind(&hello) != "sync_hello" {
        return refuse(&mut send, &conn, p, "refused: unexpected message").await;
    }
    let Some(remote_vault) = hello
        .get("vault")
        .cloned()
        .and_then(|v| serde_json::from_value::<Vault>(v).ok())
    else {
        return refuse(
            &mut send,
            &conn,
            p,
            "refused: the peer sent no usable vault",
        )
        .await;
    };
    // Membership is decided on the merged vault: a member added by another
    // device is valid, a device that was removed never is.
    let merged = match adopt_vault(p, identity, &remote_vault) {
        Ok(v) => v,
        Err(e) => return refuse(&mut send, &conn, p, &e.msg).await,
    };
    if let Err(e) = require_membership(&merged, &peer).await {
        return refuse(&mut send, &conn, p, &e.msg).await;
    }
    write_frame(
        &mut send,
        &json!({"t": "sync_vault", "vault": serde_json::to_value(&merged)?}),
    )
    .await?;

    // 1. Indexes.
    let peer_index = frame_index(&read_frame(&mut recv).await?, &merged, identity)?;
    let (catalog, warnings) = build_catalog(p)?;
    let my_index = index_of(&catalog);
    write_frame(
        &mut send,
        &json!({"t": "sync_index", "sealed": seal_value(&merged, identity, &my_index)?}),
    )
    .await?;

    // 2. Only the content the other side lacks.
    let they_need = wanted_names(&my_index, &peer_index);
    let my_needs = wanted_names(&peer_index, &my_index);
    let (files, _) = pack(&catalog, &they_need, &peer_index);
    let body = blobs_frame(files);
    write_frame(
        &mut send,
        &json!({"t": "sync_blobs", "sealed": seal_value(&merged, identity, &body)?}),
    )
    .await?;
    let blobs = frame_blobs(&read_frame(&mut recv).await?, &merged, identity)?;

    let done = read_frame(&mut recv).await?;
    if kind(&done) != "sync_done" {
        return refuse(
            &mut send,
            &conn,
            p,
            "refused: the peer stopped before its answer",
        )
        .await;
    }
    let mut report = Report {
        needed: my_needs,
        warnings,
        received: blob_bytes(&blobs),
        ..Report::default()
    };
    let remote_catalog = absorb(p, &catalog, &peer_index, &blobs, &mut report);
    if let Err(e) = check_peer_current(p, &peer) {
        return refuse(&mut send, &conn, p, &e.msg).await;
    }
    let (merged_catalog, merge_report) = merge(&catalog, &remote_catalog);
    fold_report(&mut report, merge_report);
    apply(p, &merged_catalog, &mut report)?;
    write_frame(&mut send, &json!({"t": "sync_final"})).await?;
    send.finish()?;
    // Let the peer read the last frame and close first; closing now can drop it.
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    conn.close(0u32.into(), b"done");
    crate::state::log_event(
        p,
        "peer-sync",
        "ok",
        "-",
        "-",
        &vault::short(&peer.to_z32()),
    );
    Ok(report)
}

async fn refuse(
    send: &mut SendStream,
    conn: &Connection,
    p: &Paths,
    reason: &str,
) -> Result<Report, Fail> {
    let _ = write_frame(send, &json!({"t": "refuse", "reason": reason})).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    conn.close(0u32.into(), b"refused");
    crate::state::log_event(p, "peer-sync", "refused", "-", "-", reason);
    Fail::err(EXIT_UNSAFE, reason)
}

// --- gossip notices --------------------------------------------------------

const TOPIC_CONTEXT: &str = "skill-manager gossip topic v1";
const NOTICE_CONTEXT: &str = "skill-manager gossip notice v1";

/// The gossip topic. It is derived from the vault epoch key, so only members can
/// compute it, and it changes when a removal rotates that key.
pub fn topic_id(epoch_key: &[u8; 32]) -> iroh_gossip::TopicId {
    iroh_gossip::TopicId::from(blake3::derive_key(TOPIC_CONTEXT, epoch_key))
}

fn notice_mac(epoch_key: &[u8; 32], body: &[u8]) -> String {
    let key = blake3::derive_key(NOTICE_CONTEXT, epoch_key);
    data_encoding::HEXLOWER.encode(blake3::keyed_hash(&key, body).as_bytes())
}

/// A small signed notice: "this device's registry changed". It carries a digest,
/// never skill content.
pub fn make_notice(vault: &Vault, identity: &Identity, digest: &str) -> Result<Vec<u8>, Fail> {
    let epoch_key = vault.epoch_key(identity)?;
    let mut body = json!({
        "t": "changed",
        "v": 1,
        "vault": vault.vault_id,
        "epoch": vault.epoch,
        "from": identity.id(),
        "digest": digest,
    });
    let raw = serde_json::to_vec(&body)?;
    body["mac"] = Value::from(notice_mac(&epoch_key, &raw));
    Ok(serde_json::to_vec(&body)?)
}

/// Returns the member that sent the notice, if it is a member of this vault, the
/// notice matches this vault, and its key proves membership.
pub fn read_notice(vault: &Vault, identity: &Identity, content: &[u8]) -> Result<String, Fail> {
    let mut value: Value = serde_json::from_slice(content)
        .map_err(|_| Fail::new(EXIT_UNSAFE, "refused: unreadable gossip notice"))?;
    let mac = value
        .get("mac")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Fail::new(EXIT_UNSAFE, "refused: notice without a signature"))?;
    let Some(map) = value.as_object_mut() else {
        return Fail::err(EXIT_UNSAFE, "refused: unreadable gossip notice");
    };
    map.remove("mac");
    let body = serde_json::to_vec(&value)?;
    let epoch_key = vault.epoch_key(identity)?;
    let expected = notice_mac(&epoch_key, &body);
    if !constant_eq(mac.as_bytes(), expected.as_bytes()) {
        return Fail::err(EXIT_UNSAFE, "refused: notice did not verify");
    }
    if kind(&value) != "changed"
        || value.get("vault").and_then(Value::as_str) != Some(vault.vault_id.as_str())
        || value.get("epoch").and_then(Value::as_u64) != Some(vault.epoch)
    {
        return Fail::err(EXIT_UNSAFE, "refused: notice is for another vault or epoch");
    }
    let from = value
        .get("from")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if vault.is_revoked(&from) {
        return Fail::err(EXIT_UNSAFE, "refused: notice from a removed device");
    }
    if !vault.is_member(&from) {
        return Fail::err(
            EXIT_UNSAFE,
            "refused: notice from a device that is not a member",
        );
    }
    Ok(from)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A device id with its name, for messages.
pub fn describe(vault: &Vault, id: &str) -> String {
    match vault.member(id) {
        Some(m) => format!("{} ({})", m.name, vault::short(id)),
        None => vault::short(id),
    }
}
