//! Vault and membership: which devices may sync, and the epoch key they share.
//!
//! The epoch key is wrapped separately for every member, so adding a device needs
//! no new key, and removing one rotates the key: everything written after the
//! removal is unreadable to the device that lost access.

use crate::crypto::{self, Identity};
use crate::state::{load_json, save_json, Fail, Paths, EXIT_UNSAFE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    /// The member's X25519 public key, base64.
    pub kem: String,
    pub name: String,
    pub added_at: String,
    /// Last addresses this member was reached at, so a later sync needs no ticket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addr: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Revoked {
    pub id: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vault {
    pub version: u8,
    pub vault_id: String,
    pub epoch: u64,
    /// Device id -> wrapped epoch key (base64). One slot per member.
    pub key_slots: BTreeMap<String, String>,
    pub members: Vec<Member>,
    #[serde(default)]
    pub revoked: Vec<Revoked>,
    /// The device that wrote this document, and its signature over the rest.
    /// A peer adopts a vault only when a device it already trusts signed it.
    #[serde(default)]
    pub signed_by: String,
    #[serde(default)]
    pub sig: String,
}

impl Vault {
    pub fn new(identity: &Identity, name: &str) -> Result<Self, Fail> {
        let vault_id = data_encoding::HEXLOWER.encode(&crypto::random::<16>()?);
        let epoch_key: [u8; 32] = crypto::random()?;
        let mut vault = Self {
            version: 1,
            vault_id,
            epoch: 1,
            key_slots: BTreeMap::new(),
            members: Vec::new(),
            revoked: Vec::new(),
            signed_by: String::new(),
            sig: String::new(),
        };
        vault.members.push(Member {
            id: identity.id(),
            kem: crypto::b64(&identity.kem_public),
            name: name.to_string(),
            added_at: crate::state::now(),
            addr: Vec::new(),
        });
        vault.fill_slots(&epoch_key)?;
        vault.sign(identity)?;
        Ok(vault)
    }

    /// The bytes a member signs: the whole document except the signature.
    fn canonical(&self) -> Result<Vec<u8>, Fail> {
        let mut copy = self.clone();
        copy.signed_by = String::new();
        copy.sig = String::new();
        let body = serde_json::to_vec(&copy).map_err(Fail::from)?;
        let mut out = b"skill-manager vault v1".to_vec();
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn sign(&mut self, identity: &Identity) -> Result<(), Fail> {
        self.signed_by = identity.id();
        self.sig = String::new();
        let body = self.canonical()?;
        self.sig = crypto::b64(&identity.net.sign(&body).to_bytes());
        Ok(())
    }

    pub fn signature_ok(&self) -> bool {
        let Ok(key) = iroh::PublicKey::from_z32(&self.signed_by) else {
            return false;
        };
        let Ok(sig) = crypto::unb64(&self.sig) else {
            return false;
        };
        let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
            return false;
        };
        let sig = iroh::Signature::from_bytes(&sig);
        let Ok(body) = self.canonical() else {
            return false;
        };
        key.verify(&body, &sig).is_ok()
    }

    fn aad(&self) -> String {
        format!("{}:{}", self.vault_id, self.epoch)
    }

    pub fn fill_slots(&mut self, epoch_key: &[u8; 32]) -> Result<(), Fail> {
        let aad = self.aad();
        self.key_slots.clear();
        for member in &self.members {
            let kem = crypto::unb64(&member.kem)?;
            let kem: [u8; 32] = kem
                .try_into()
                .map_err(|_| Fail::new(EXIT_UNSAFE, "member key is not 32 bytes"))?;
            let wrapped = crypto::wrap_to(
                &x25519_dalek::PublicKey::from(kem),
                epoch_key,
                aad.as_bytes(),
            )?;
            self.key_slots
                .insert(member.id.clone(), crypto::b64(&wrapped));
        }
        Ok(())
    }

    /// This device's copy of the epoch key.
    pub fn epoch_key(&self, identity: &Identity) -> Result<[u8; 32], Fail> {
        let slot = self
            .key_slots
            .get(&identity.id())
            .ok_or_else(|| Fail::new(EXIT_UNSAFE, "this device holds no key for the vault"))?;
        let wrapped = crypto::unb64(slot)?;
        let raw = identity.open_own(&wrapped, self.aad().as_bytes())?;
        raw.as_slice()
            .try_into()
            .map_err(|_| Fail::new(EXIT_UNSAFE, "vault key has the wrong size"))
    }

    pub fn add_member(
        &mut self,
        identity: &Identity,
        id: &str,
        kem: &[u8; 32],
        name: &str,
    ) -> Result<(), Fail> {
        if self.is_revoked(id) {
            return Fail::err(
                EXIT_UNSAFE,
                "refused: this device was removed from the vault before",
            );
        }
        if self.member(id).is_some() {
            return Fail::err(EXIT_UNSAFE, "refused: this device is already a member");
        }
        let epoch_key = self.epoch_key(identity)?;
        self.members.push(Member {
            id: id.to_string(),
            kem: crypto::b64(kem),
            name: name.to_string(),
            added_at: crate::state::now(),
            addr: Vec::new(),
        });
        self.fill_slots(&epoch_key)?;
        self.sign(identity)
    }

    /// Drops one device and rotates the epoch key, so later payloads are sealed
    /// under a key the removed device never received.
    pub fn revoke_member(&mut self, identity: &Identity, id: &str) -> Result<(), Fail> {
        let Some(member) = self.member(id).cloned() else {
            return Fail::err(EXIT_ERR_UNKNOWN, format!("unknown device: {id}"));
        };
        if member.id == identity.id() {
            return Fail::err(
                EXIT_UNSAFE,
                "refused: a device cannot remove itself from its own vault",
            );
        }
        self.members.retain(|m| m.id != id);
        self.revoked.push(Revoked {
            id: member.id.clone(),
            at: crate::state::now(),
            name: member.name.clone(),
        });
        self.epoch += 1;
        let epoch_key: [u8; 32] = crypto::random()?;
        self.fill_slots(&epoch_key)?;
        self.sign(identity)
    }

    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    pub fn member_by_name(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.name == name)
    }

    pub fn is_member(&self, id: &str) -> bool {
        self.member(id).is_some()
    }

    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked.iter().any(|r| r.id == id)
    }

    pub fn remember_addr(&mut self, id: &str, addr: Vec<String>) {
        if let Some(m) = self.members.iter_mut().find(|m| m.id == id) {
            m.addr = addr;
        }
    }

    /// Members other than this device, with every address known for them.
    pub fn peers(&self, me: &str) -> Vec<(String, Vec<String>)> {
        self.members
            .iter()
            .filter(|m| m.id != me)
            .map(|m| (m.id.clone(), m.addr.clone()))
            .collect()
    }
}

const EXIT_ERR_UNKNOWN: i32 = crate::state::EXIT_ERR;

pub fn load(p: &Paths) -> Result<Option<Vault>, Fail> {
    let value = load_json(&p.vault(), Value::Null)?;
    if value.is_null() {
        return Ok(None);
    }
    let vault: Vault = serde_json::from_value(value).map_err(|e| {
        Fail::new(
            EXIT_UNSAFE,
            format!("corrupt vault state {}: {e}", p.vault().display()),
        )
    })?;
    if !vault.signature_ok() {
        return Fail::err(
            EXIT_UNSAFE,
            format!(
                "vault state {} does not verify; refused",
                p.vault().display()
            ),
        );
    }
    Ok(Some(vault))
}

pub fn require(p: &Paths) -> Result<Vault, Fail> {
    match load(p)? {
        Some(v) => Ok(v),
        None => Fail::err(
            EXIT_ERR_UNKNOWN,
            "no vault on this machine yet; run 'skill-manager init' first",
        ),
    }
}

/// Every write signs the document, so an unsigned or edited vault never lands.
pub fn save(p: &Paths, vault: &mut Vault, identity: &Identity) -> Result<(), Fail> {
    let _lock = crate::state::lock(p)?;
    vault.sign(identity)?;
    let value = serde_json::to_value(&*vault)?;
    save_json(&p.vault(), &value)?;
    crate::state::restrict(&p.vault(), 0o600);
    Ok(())
}

/// Remembers where a member was reached, without writing back a stale vault.
pub fn remember_peer(
    p: &Paths,
    identity: &Identity,
    id: &str,
    addrs: Vec<String>,
) -> Result<(), Fail> {
    let _lock = crate::state::lock(p)?;
    let mut vault = require(p)?;
    if vault.member(id).is_none() {
        return Ok(());
    }
    vault.remember_addr(id, addrs);
    save(p, &mut vault, identity)
}

/// The device name stored beside the seed.
pub fn device_name(p: &Paths, identity: &Identity) -> Result<String, Fail> {
    let value = load_json(&p.device(), json!({}))?;
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if name.is_empty() {
        Ok(short_id(identity))
    } else {
        Ok(name)
    }
}

pub fn save_device_name(p: &Paths, identity: &Identity, name: &str) -> Result<(), Fail> {
    let value = json!({
        "version": 1,
        "name": name,
        "id": identity.id(),
        "created_at": crate::state::now(),
    });
    save_json(&p.device(), &value)?;
    crate::state::restrict(&p.device(), 0o600);
    Ok(())
}

/// A short, readable form of a device id: the first 12 characters.
pub fn short_id(identity: &Identity) -> String {
    identity.id().chars().take(12).collect()
}

pub fn short(id: &str) -> String {
    id.chars().take(12).collect()
}
