//! Device identity, key wrapping and payload sealing.
//!
//! Two keys come from one 32-byte device seed, under separate contexts:
//! an Ed25519 key that is the device's transport identity, and an X25519 key
//! that receives wrapped epoch keys. Every payload that leaves the machine is
//! sealed under the vault's epoch key, and rotating that key makes everything
//! written after the rotation unreadable to a device that was removed.

use crate::state::{restrict, Fail, Paths, EXIT_UNSAFE};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use iroh::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const NET_CONTEXT: &str = "skill-manager net key v1";
pub const KEM_CONTEXT: &str = "skill-manager kem key v1";
const WRAP_CONTEXT: &str = "skill-manager wrap v1";
const DATA_CONTEXT: &str = "skill-manager data v1";
const PAIR_SIGN_CONTEXT: &[u8] = b"skill-manager pair v1";

#[derive(Clone)]
pub struct Identity {
    pub net: SecretKey,
    pub kem: StaticSecret,
    pub kem_public: [u8; 32],
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl Identity {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let net_bytes = blake3::derive_key(NET_CONTEXT, seed);
        let net = SecretKey::from_bytes(&net_bytes);
        let kem_bytes = blake3::derive_key(KEM_CONTEXT, seed);
        let kem = StaticSecret::from(kem_bytes);
        let kem_public = X25519Public::from(&kem).to_bytes();
        Self {
            net,
            kem,
            kem_public,
        }
    }

    /// The device id: this machine's transport public key, base32 text.
    pub fn id(&self) -> String {
        self.net.public().to_z32()
    }

    pub fn id_key(&self) -> PublicKey {
        self.net.public()
    }

    /// Proof that a KEM key belongs to this transport identity.
    pub fn sign_pair(&self, token: &[u8], kem: &[u8; 32]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(PAIR_SIGN_CONTEXT);
        msg.extend_from_slice(token);
        msg.extend_from_slice(kem);
        self.net.sign(&msg).to_bytes().to_vec()
    }

    pub fn seal_to(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
        seal_to(&self.kem, data, aad)
    }

    pub fn open_own(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
        open_with(&self.kem, sealed, aad)
    }
}

pub fn verify_pair(peer: &PublicKey, token: &[u8], kem: &[u8; 32], sig: &[u8]) -> bool {
    let mut msg = Vec::new();
    msg.extend_from_slice(PAIR_SIGN_CONTEXT);
    msg.extend_from_slice(token);
    msg.extend_from_slice(kem);
    match sig.try_into() {
        Ok(sig) => peer.verify(&msg, &sig).is_ok(),
        Err(_) => false,
    }
}

pub fn random<const N: usize>() -> Result<[u8; N], Fail> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Fail::new(EXIT_UNSAFE, format!("no system randomness: {e}")))?;
    Ok(bytes)
}

/// A deterministic, keyed, random-nonce encryption. The nonce leads the output.
fn seal_with_key(key: [u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    let nonce_bytes: [u8; 24] = random()?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut out = nonce_bytes.to_vec();
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: data, aad })
        .map_err(|_| Fail::new(EXIT_UNSAFE, "sealing failed"))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open_with_key(key: [u8; 32], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    if sealed.len() < 24 + 16 {
        return Fail::err(EXIT_UNSAFE, "sealed payload is too short");
    }
    let (nonce, body) = sealed.split_at(24);
    let cipher = XChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
        .map_err(|_| {
            Fail::new(
                EXIT_UNSAFE,
                "sealed payload was refused: wrong key or changed data",
            )
        })
}

/// X25519 to an ephemeral key, then XChaCha20-Poly1305. Output is
/// `ephemeral public (32) | nonce (24) | ciphertext`.
pub fn seal_to(recipient_kem: &StaticSecret, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    let recipient = X25519Public::from(recipient_kem);
    wrap_to(&recipient, data, aad)
}

pub fn wrap_to(recipient: &X25519Public, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    let eph_bytes: [u8; 32] = random()?;
    let eph = StaticSecret::from(eph_bytes);
    let eph_public = X25519Public::from(&eph);
    let shared = eph.diffie_hellman(recipient);
    let key = wrap_key(
        shared.as_bytes(),
        eph_public.as_bytes(),
        recipient.as_bytes(),
        aad,
    );
    let mut out = eph_public.as_bytes().to_vec();
    out.extend_from_slice(&seal_with_key(key, data, aad)?);
    Ok(out)
}

pub fn open_with(receiver: &StaticSecret, wrapped: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    if wrapped.len() < 32 {
        return Fail::err(EXIT_UNSAFE, "wrapped key is too short");
    }
    let (eph_bytes, rest) = wrapped.split_at(32);
    let eph_arr: [u8; 32] = eph_bytes
        .try_into()
        .map_err(|_| Fail::new(EXIT_UNSAFE, "wrapped key is malformed"))?;
    let eph = X25519Public::from(eph_arr);
    let shared = receiver.diffie_hellman(&eph);
    let me = X25519Public::from(receiver);
    let key = wrap_key(shared.as_bytes(), &eph_arr, me.as_bytes(), aad);
    open_with_key(key, rest, aad)
}

fn wrap_key(shared: &[u8; 32], eph: &[u8; 32], recipient: &[u8; 32], aad: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(96 + aad.len());
    material.extend_from_slice(shared);
    material.extend_from_slice(eph);
    material.extend_from_slice(recipient);
    material.extend_from_slice(aad);
    blake3::derive_key(WRAP_CONTEXT, &material)
}

/// The symmetric key for vault payloads, derived from the epoch key.
pub fn data_key(epoch_key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(DATA_CONTEXT, epoch_key)
}

pub fn seal_epoch(epoch_key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    seal_with_key(data_key(epoch_key), data, aad)
}

pub fn open_epoch(epoch_key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    open_with_key(data_key(epoch_key), sealed, aad)
}

// --- device seed -----------------------------------------------------------

/// Reads the device seed, creating it once with `0600`.
pub fn load_seed(p: &Paths) -> Result<Zeroizing<[u8; 32]>, Fail> {
    let path = p.seed();
    if let Ok(bytes) = fs::read(&path) {
        if bytes.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bytes);
            return Ok(Zeroizing::new(seed));
        }
        return Fail::err(
            EXIT_UNSAFE,
            format!("{} is not a 32-byte device seed", path.display()),
        );
    }
    fs::create_dir_all(p.ident())?;
    restrict(&p.ident(), 0o700);
    let seed: [u8; 32] = random()?;
    write_private(&path, &seed)?;
    Ok(Zeroizing::new(seed))
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        restrict(parent, 0o700);
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    restrict(&tmp, 0o600);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_identity(p: &Paths) -> Result<Identity, Fail> {
    let seed = load_seed(p)?;
    Ok(Identity::from_seed(&seed))
}

// --- pairing ticket --------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub v: u8,
    pub id: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub addrs: Vec<String>,
    pub token: String,
}

const TICKET_PREFIX: &str = "sm2-";

impl Ticket {
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        format!(
            "{TICKET_PREFIX}{}",
            data_encoding::BASE32_NOPAD.encode(&json).to_lowercase()
        )
    }

    pub fn decode(text: &str) -> Result<Self, Fail> {
        let text = text.trim().replace([' ', '\n', '\r'], "");
        let body = text
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| Fail::new(EXIT_UNSAFE, "refused: this is not a pairing code"))?;
        let bytes = data_encoding::BASE32_NOPAD
            .decode(body.to_uppercase().as_bytes())
            .map_err(|_| Fail::new(EXIT_UNSAFE, "refused: pairing code is malformed"))?;
        let ticket: Ticket = serde_json::from_slice(&bytes)
            .map_err(|_| Fail::new(EXIT_UNSAFE, "refused: pairing code is malformed"))?;
        if ticket.v != 1 {
            return Fail::err(
                EXIT_UNSAFE,
                "refused: pairing code version is not supported",
            );
        }
        Ok(ticket)
    }

    pub fn token_bytes(&self) -> Result<[u8; 16], Fail> {
        let raw = data_encoding::HEXLOWER
            .decode(self.token.as_bytes())
            .map_err(|_| Fail::new(EXIT_UNSAFE, "refused: pairing code is malformed"))?;
        raw.as_slice()
            .try_into()
            .map_err(|_| Fail::new(EXIT_UNSAFE, "refused: pairing code is malformed"))
    }
}

pub fn new_token() -> Result<String, Fail> {
    let token: [u8; 16] = random()?;
    Ok(data_encoding::HEXLOWER.encode(&token))
}

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, Fail> {
    B64.decode(text.trim())
        .map_err(|_| Fail::new(EXIT_UNSAFE, "state holds invalid base64"))
}

/// Wipes a copy the caller cannot avoid making.
pub fn wipe(bytes: &mut Vec<u8>) {
    bytes.zeroize();
}
