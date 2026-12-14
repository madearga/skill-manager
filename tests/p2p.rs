//! Two isolated peers over a real iroh transport, loopback only: no relay and
//! no address lookup are configured, so nothing leaves the machine.

use serde_json::Value;
use skill_manager::crypto::{self, Identity};
use skill_manager::p2p;
use skill_manager::skill;
use skill_manager::state::{self, Paths};
use skill_manager::vault::{self, Vault};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

struct Peer {
    _dir: TempDir,
    p: Paths,
    id: Identity,
}

fn peer(name: &str) -> Peer {
    let dir = tempfile::tempdir().expect("temp dir");
    let p = Paths::resolve(Some(dir.path().to_str().expect("path"))).expect("paths");
    p.ensure_root().expect("root");
    let id = crypto::load_identity(&p).expect("identity");
    let mut vault = Vault::new(&id, name).expect("vault");
    vault::save(&p, &mut vault, &id).expect("save vault");
    vault::save_device_name(&p, &id, name).expect("device name");
    Peer { _dir: dir, p, id }
}

fn add_skill(p: &Paths, name: &str, body: &str) -> String {
    let dir = tempfile::tempdir().expect("skill dir");
    std::fs::write(
        dir.path().join("SKILL.md"),
        format!(
            "---\nname: {name}\ndescription: test skill {name}.\nlicense: MIT\n---\n\n{body}\n"
        ),
    )
    .expect("write skill");
    std::fs::write(dir.path().join("notes.md"), body).expect("write notes");
    let source = skill::inspect_source(dir.path(), None).expect("inspect");
    skill::store_copy(dir.path(), p, &source.name).expect("store copy");
    let (mut reg, _) = state::load_state(p).expect("state");
    let entry = skill::skill_entry(&source, "local:test", &state::now());
    reg["skills"]
        .as_object_mut()
        .expect("skills")
        .insert(source.name.clone(), Value::Object(entry));
    state::save_json(&p.registry(), &reg).expect("save registry");
    source.digest
}

fn digest_of(p: &Paths, name: &str) -> Option<String> {
    let (reg, _) = state::load_state(p).ok()?;
    reg.get("skills")?
        .get(name)?
        .get("digest")?
        .as_str()
        .map(str::to_string)
}

fn port_of(p: &Paths) -> u16 {
    state::load_json(&p.device(), Value::Null)
        .ok()
        .and_then(|v| v.get("port").and_then(Value::as_u64))
        .and_then(|v| u16::try_from(v).ok())
        .expect("loopback port")
}

fn loopback(p: &Paths) -> String {
    format!("127.0.0.1:{}", port_of(p))
}

async fn pair(host: &Peer, guest: &Peer) {
    let offer = p2p::pair_offer(&host.p, &host.id, true, None)
        .await
        .expect("offer");
    let ticket = offer.ticket.clone();
    let (gp, gid) = (guest.p.clone(), guest.id.clone());
    let joiner =
        tokio::spawn(async move { p2p::pair_join(&gp, &gid, &ticket, true, Some("guest")).await });
    let member = offer.wait(Duration::from_secs(30)).await.expect("pairing");
    assert_eq!(member.id, guest.id.id());
    joiner.await.expect("join task").expect("join");
}

/// Serves in the background for the length of one sync, then stops.
async fn with_serve<F, T>(host: &Peer, body: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let serving = {
        let (p, id) = (host.p.clone(), host.id.clone());
        tokio::spawn(async move { p2p::serve(&p, &id, true, Duration::from_secs(20)).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    let out = body.await;
    serving.abort();
    out
}

#[tokio::test]
async fn pairing_then_sync_moves_a_real_skill_both_ways() {
    let host = peer("laptop");
    let guest = peer("phone");
    pair(&host, &guest).await;

    let digest = add_skill(&host.p, "alpha", "alpha body");
    with_serve(&host, async {
        p2p::sync_with(&guest.p, &guest.id, &host.id.id(), &[], true)
            .await
            .expect("pull from host");
    })
    .await;
    assert_eq!(
        digest_of(&guest.p, "alpha").as_deref(),
        Some(digest.as_str())
    );
    assert!(skill::verify_skill(&guest.p, "alpha", &skill_entry(&guest.p, "alpha")).is_ok());

    // The other direction: the host pulls what the guest wrote.
    let back = add_skill(&guest.p, "beta", "beta body");
    with_serve(&guest, async {
        p2p::sync_with(
            &host.p,
            &host.id,
            &guest.id.id(),
            &[loopback(&guest.p)],
            true,
        )
        .await
        .expect("pull from guest");
    })
    .await;
    assert_eq!(digest_of(&host.p, "beta").as_deref(), Some(back.as_str()));
    assert_eq!(
        digest_of(&host.p, "alpha").as_deref(),
        Some(digest.as_str())
    );
}

fn skill_entry(p: &Paths, name: &str) -> serde_json::Map<String, Value> {
    let (reg, _) = state::load_state(p).expect("state");
    reg["skills"][name].as_object().cloned().expect("entry")
}

/// A device that copied the vault document must not be able to write itself in.
#[tokio::test]
async fn an_unauthorized_peer_is_refused_and_changes_nothing() {
    let host = peer("laptop");
    let friend = peer("phone");
    pair(&host, &friend).await;
    let digest = add_skill(&host.p, "alpha", "alpha body");
    let _ = digest;

    let stranger = peer("stranger");
    // Forge a vault with the host's vault id, signed by the stranger itself.
    let host_vault = vault::require(&host.p).expect("host vault");
    let mut forged = Vault::new(&stranger.id, "stranger").expect("forged");
    forged.vault_id = host_vault.vault_id.clone();
    forged.epoch = host_vault.epoch;
    let key: [u8; 32] = crypto::random().expect("key");
    forged.fill_slots(&key).expect("slots");
    forged.sign(&stranger.id).expect("sign");
    vault::save(&stranger.p, &mut forged, &stranger.id).expect("save forged");

    let mut stranger_reg = state::load_state(&stranger.p).expect("state").0;
    // The stranger also tries to push content of its own.
    add_skill(&stranger.p, "planted", "planted body");
    let _ = &mut stranger_reg;

    let result = with_serve(&host, async {
        p2p::sync_with(
            &stranger.p,
            &stranger.id,
            &host.id.id(),
            &[loopback(&host.p)],
            true,
        )
        .await
    })
    .await;
    let error = result.expect_err("the host must refuse a device it never admitted");
    assert!(
        error.msg.contains("not a member of the vault"),
        "the host itself must refuse: {}",
        error.msg
    );

    assert_eq!(digest_of(&host.p, "planted"), None);
    assert!(digest_of(&host.p, "alpha").is_some());
}

#[tokio::test]
async fn a_removed_device_can_not_sync_and_gets_no_new_data() {
    let host = peer("laptop");
    let guest = peer("phone");
    pair(&host, &guest).await;
    add_skill(&host.p, "alpha", "alpha body");
    with_serve(&host, async {
        p2p::sync_with(&guest.p, &guest.id, &host.id.id(), &[], true)
            .await
            .expect("first pull");
    })
    .await;
    assert!(digest_of(&guest.p, "alpha").is_some());

    let mut host_vault = vault::require(&host.p).expect("vault");
    let before = host_vault.epoch;
    host_vault
        .revoke_member(&host.id, &guest.id.id())
        .expect("revoke");
    vault::save(&host.p, &mut host_vault, &host.id).expect("save");
    assert_eq!(
        host_vault.epoch,
        before + 1,
        "removal rotates the epoch key"
    );

    add_skill(&host.p, "secret-skill", "only after the removal");
    let result = with_serve(&host, async {
        p2p::sync_with(&guest.p, &guest.id, &host.id.id(), &[], true).await
    })
    .await;
    let error = result.expect_err("the removed device must not sync");
    assert!(
        error.msg.contains("removed from the vault"),
        "the host must refuse the removed device: {}",
        error.msg
    );
    assert_eq!(digest_of(&guest.p, "secret-skill"), None);
    // Its own state is untouched and still verifies.
    assert!(skill::verify_skill(&guest.p, "alpha", &skill_entry(&guest.p, "alpha")).is_ok());
}

#[tokio::test]
async fn content_that_does_not_match_its_pins_is_never_written() {
    let host = peer("laptop");
    add_skill(&host.p, "alpha", "alpha body");
    let (catalog, _) = p2p::build_catalog(&host.p).expect("catalog");

    // A peer that changed the bytes but kept the pins.
    let mut tampered = catalog.clone();
    if let Some(files) = tampered.files.get_mut("alpha") {
        files.insert("SKILL.md".into(), crypto::b64(b"changed"));
    }
    let empty = p2p::Catalog::default();
    let (merged, report) = p2p::merge(&empty, &tampered);
    assert!(
        report.warnings.iter().any(|w| w.contains("pins")),
        "{:?}",
        report.warnings
    );

    let guest = peer("phone");
    let mut guest_report = p2p::Report::default();
    p2p::apply(&guest.p, &merged, &mut guest_report).expect("apply");
    assert!(!guest.p.store().join("alpha").exists());
    assert_eq!(guest_report.applied.len(), 0);
}

#[test]
fn sealed_payloads_need_the_epoch_key() {
    let old_key: [u8; 32] = crypto::random().expect("key");
    let new_key: [u8; 32] = crypto::random().expect("key");
    let aad = b"vault:1";
    let sealed = crypto::seal_epoch(&old_key, b"MARKER-only-after-rotation", aad).expect("seal");
    assert!(!String::from_utf8_lossy(&sealed).contains("MARKER"));
    assert_eq!(
        crypto::open_epoch(&old_key, &sealed, aad).expect("open"),
        b"MARKER-only-after-rotation"
    );
    assert!(crypto::open_epoch(&new_key, &sealed, aad).is_err());
    assert!(crypto::open_epoch(&old_key, &sealed, b"vault:2").is_err());
}

#[test]
fn a_wrapped_key_only_opens_for_its_recipient() {
    let alice = Identity::from_seed(&[1u8; 32]);
    let bob = Identity::from_seed(&[2u8; 32]);
    let wrapped = crypto::wrap_to(
        &x25519_dalek::PublicKey::from(&alice.kem),
        b"epoch-key",
        b"slot",
    )
    .expect("wrap");
    assert_eq!(
        alice.open_own(&wrapped, b"slot").expect("open"),
        b"epoch-key"
    );
    assert!(bob.open_own(&wrapped, b"slot").is_err());
}

#[test]
fn a_vault_document_is_refused_when_edited() {
    let host = peer("laptop");
    let mut vault = vault::require(&host.p).expect("vault");
    vault.epoch = 9;
    let path = host.p.vault();
    std::fs::write(&path, serde_json::to_vec(&vault).expect("json")).expect("write");
    let error = vault::load(&host.p).expect_err("an edited vault must not load");
    assert!(error.msg.contains("does not verify"), "{}", error.msg);
}

#[test]
fn a_skill_folder_outside_the_store_is_never_accepted() {
    assert!(skill::check_rel("../escape").is_err());
    assert!(skill::check_rel("/etc/passwd").is_err());
    assert!(skill::check_rel("a/../../b").is_err());
    assert!(skill::check_rel("references/notes.md").is_ok());
    let _ = Path::new(".");
}
