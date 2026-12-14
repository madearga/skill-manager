//! End-to-end: two devices, paired once, both daemons on loopback only. No
//! relay, no public discovery, and a temporary root for every device.

use serde_json::Value;
use skill_manager::crypto::{self, Identity};
use skill_manager::daemon::{self, Options};
use skill_manager::p2p;
use skill_manager::skill;
use skill_manager::state::{self, Paths};
use skill_manager::vault::{self, Vault};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;
use tempfile::TempDir;

/// The daemons listen on a fixed loopback port per device, so one test at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Peer {
    dir: TempDir,
    p: Paths,
    id: Identity,
    name: String,
}

impl Peer {
    fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let p =
            Paths::resolve(Some(dir.path().join("state").to_str().expect("path"))).expect("paths");
        p.ensure_root().expect("root");
        let id = crypto::load_identity(&p).expect("identity");
        let mut vault = Vault::new(&id, name).expect("vault");
        vault::save(&p, &mut vault, &id).expect("save vault");
        vault::save_device_name(&p, &id, name).expect("device name");
        Self {
            dir,
            p,
            id,
            name: name.to_string(),
        }
    }

    fn home(&self) -> &Path {
        self.dir.path()
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_skill-manager"))
            .arg("--root")
            .arg(self.p.root.as_os_str())
            .args(args)
            .current_dir(self.home())
            .env("HOME", self.home())
            .output()
            .expect("run the binary")
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.cli(args);
        assert!(
            out.status.code() == Some(0),
            "{args:?} failed for {}: {}{}",
            self.name,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn add(&self, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let folder = self.home().join("src").join(name);
        std::fs::create_dir_all(&folder).unwrap();
        let mut front = format!("---\nname: {name}\ndescription: skill {name} for the test.\nlicense: MIT\n---\n\n# body\n");
        front.push_str(name);
        std::fs::write(folder.join("SKILL.md"), front).unwrap();
        for (rel, body) in files {
            let path = folder.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, body).unwrap();
        }
        folder
    }

    fn digest(&self, name: &str) -> Option<String> {
        let (reg, _) = state::load_state(&self.p).ok()?;
        reg.get("skills")?
            .get(name)?
            .get("digest")?
            .as_str()
            .map(str::to_string)
    }

    fn skill_names(&self) -> Vec<String> {
        let (reg, _) = state::load_state(&self.p).ok().unwrap_or_default();
        let mut names: Vec<String> = reg
            .get("skills")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    fn verify(&self, name: &str) -> bool {
        let (reg, _) = state::load_state(&self.p).expect("state");
        let Some(entry) = reg.get("skills").and_then(|s| s.get(name)) else {
            return false;
        };
        let Some(entry) = entry.as_object() else {
            return false;
        };
        skill::verify_skill(&self.p, name, entry).is_ok()
    }
}

async fn pair(host: &Peer, guest: &Peer) {
    let offer = p2p::pair_offer(&host.p, &host.id, true, None)
        .await
        .expect("offer");
    let ticket = offer.ticket.clone();
    let (gp, gid) = (guest.p.clone(), guest.id.clone());
    let joiner =
        tokio::spawn(async move { p2p::pair_join(&gp, &gid, &ticket, true, Some("guest")).await });
    offer.wait(Duration::from_secs(30)).await.expect("pairing");
    joiner.await.expect("join task").expect("join");
}

fn options() -> Options {
    Options {
        offline: true,
        interval: Duration::from_secs(1),
        watch: Duration::from_millis(200),
        once: false,
        max_runtime: Some(Duration::from_secs(120)),
    }
}

async fn wait_for(mut check: impl FnMut() -> bool, seconds: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(seconds);
    while std::time::Instant::now() < deadline {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check()
}

/// Starts a daemon and gives it a moment to bind its port.
async fn start(peer: &Peer) -> tokio::task::JoinHandle<()> {
    let (p, id) = (peer.p.clone(), peer.id.clone());
    let handle = tokio::spawn(async move {
        if let Err(e) = daemon::run(&p, &id, options()).await {
            eprintln!("daemon stopped: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(600)).await;
    handle
}

async fn stop(handle: tokio::task::JoinHandle<()>) {
    handle.abort();
    let _ = handle.await;
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_travels_with_no_manual_pull_and_keeps_its_pins() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let src = laptop.add("alpha", &[("notes.md", "first notes\n")]);
    laptop.ok(&["add", src.to_str().unwrap()]);
    let first = laptop.digest("alpha").expect("digest");

    let a = start(&laptop).await;
    let b = start(&phone).await;
    assert!(
        wait_for(
            || phone.digest("alpha").as_deref() == Some(first.as_str()),
            30
        )
        .await,
        "the other device never received the skill"
    );
    assert!(phone.verify("alpha"), "the copy must match its pins");

    // A change with no `pull`: the watcher sees it, the notice goes out, the
    // daemons exchange only what differs.
    std::fs::write(src.join("notes.md"), "second notes\n").unwrap();
    laptop.ok(&["update", src.to_str().unwrap()]);
    let second = laptop.digest("alpha").expect("digest");
    assert_ne!(first, second);
    assert!(
        wait_for(
            || phone.digest("alpha").as_deref() == Some(second.as_str()),
            30
        )
        .await,
        "the update never arrived"
    );
    assert!(phone.verify("alpha"));

    // A change that needs no approval does not drop the skill either.
    assert_eq!(phone.skill_names(), vec!["alpha".to_string()]);
    let pending_after = phone.p.pending();
    assert!(
        wait_for(|| !pending_after.exists(), 15).await,
        "the pending marker should clear after a successful sync"
    );
    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_catches_up_when_it_returns() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let a = start(&laptop).await;
    let src = laptop.add("beta", &[("notes.md", "written while away\n")]);
    laptop.ok(&["add", src.to_str().unwrap()]);
    let digest = laptop.digest("beta").expect("digest");

    // The other device comes back later: its daemon catches up at start.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let b = start(&phone).await;
    assert!(
        wait_for(
            || phone.digest("beta").as_deref() == Some(digest.as_str()),
            30
        )
        .await,
        "the returning device did not catch up"
    );
    assert!(phone.verify("beta"));
    assert!(!laptop.p.pending().exists(), "nothing left to send");

    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_changes_keep_both_versions() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let src = laptop.add("gamma", &[("notes.md", "shared base\n")]);
    laptop.ok(&["add", src.to_str().unwrap()]);
    let base = laptop.digest("gamma").expect("digest");

    let a = start(&laptop).await;
    let b = start(&phone).await;
    assert!(
        wait_for(
            || phone.digest("gamma").as_deref() == Some(base.as_str()),
            30
        )
        .await
    );
    stop(a).await;
    stop(b).await;

    // Both devices edit the same skill from the same base, in the same second.
    std::fs::write(src.join("notes.md"), "laptop version\n").unwrap();
    laptop.ok(&["update", src.to_str().unwrap()]);
    let phone_src = phone.add("gamma", &[("notes.md", "phone version\n")]);
    phone.ok(&["update", phone_src.to_str().unwrap()]);
    for peer in [&laptop, &phone] {
        let (mut reg, _) = state::load_state(&peer.p).expect("state");
        if let Some(entry) = reg
            .get_mut("skills")
            .and_then(|s| s.get_mut("gamma"))
            .and_then(Value::as_object_mut)
        {
            entry.insert(
                "updated_at".into(),
                Value::from("2026-01-01T00:00:00+00:00"),
            );
        }
        state::save_json(&peer.p.registry(), &reg).expect("save");
    }
    let laptop_digest = laptop.digest("gamma").expect("digest");
    let phone_digest = phone.digest("gamma").expect("digest");
    assert_ne!(laptop_digest, phone_digest);

    let a = start(&laptop).await;
    let b = start(&phone).await;
    let both = |peer: &Peer| {
        let names = peer.skill_names();
        names.len() == 2 && names.iter().all(|n| n.starts_with("gamma"))
    };
    assert!(
        wait_for(|| both(&laptop) && both(&phone), 45).await,
        "names: laptop {:?} phone {:?}",
        laptop.skill_names(),
        phone.skill_names()
    );
    assert_eq!(laptop.skill_names(), phone.skill_names());
    let (l, p) = (laptop.skill_names(), phone.skill_names());
    let conflict = l.iter().find(|n| *n != "gamma").expect("conflict copy");
    assert_eq!(p.iter().find(|n| *n != "gamma"), Some(conflict));
    // Neither version is lost: both digests still exist, on both devices.
    for digest in [&laptop_digest, &phone_digest] {
        let present = |peer: &Peer| {
            peer.skill_names()
                .iter()
                .any(|n| peer.digest(n).as_ref() == Some(digest))
        };
        assert!(present(&laptop), "lost {digest} on the laptop");
        assert!(present(&phone), "lost {digest} on the phone");
    }
    for name in [&"gamma".to_string(), conflict] {
        assert!(laptop.verify(name), "laptop {name} must verify");
        assert!(phone.verify(name), "phone {name} must verify");
    }
    // The two devices agree, so the next round adds nothing.
    assert!(
        wait_for(|| laptop.skill_names() == phone.skill_names(), 10).await,
        "the devices did not converge"
    );

    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arrived_change_needs_local_approval_before_an_agent_gets_it() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let src = laptop.add("delta", &[("notes.md", "v1\n")]);
    laptop.ok(&["add", src.to_str().unwrap()]);
    let a = start(&laptop).await;
    let b = start(&phone).await;
    let first = laptop.digest("delta").expect("digest");
    assert!(
        wait_for(
            || phone.digest("delta").as_deref() == Some(first.as_str()),
            30
        )
        .await
    );

    // The local decision: allowed for one agent, copied into its folder.
    let dest = laptop.home().join("agent-skills");
    laptop.ok(&["allow", "a1", "delta"]);
    laptop.ok(&["sync", "a1", "delta", "--to", dest.to_str().unwrap()]);
    assert!(dest.join("delta").is_dir());

    // The other device changes it; that must not reach the agent by itself.
    std::fs::write(src.join("notes.md"), "v2 from the phone\n").unwrap();
    phone.ok(&[
        "update",
        phone_src(&phone, "delta", "v2 from the phone")
            .to_str()
            .unwrap(),
    ]);
    let second = phone.digest("delta").expect("digest");
    assert!(
        wait_for(
            || laptop.digest("delta").as_deref() == Some(second.as_str()),
            30
        )
        .await,
        "the change never arrived"
    );
    let (_, agents) = state::load_state(&laptop.p).expect("state");
    let allowed = agents
        .get("agents")
        .and_then(|a| a.get("a1"))
        .and_then(|r| r.get("allowed"))
        .and_then(|a| a.get("delta"));
    assert!(
        allowed.is_none(),
        "the arrived change must not stay allowed"
    );
    assert!(
        !dest.join("delta").exists(),
        "the managed copy of the old version must be gone"
    );
    // The skill itself is kept and verified; only the approval is gone.
    assert!(laptop.verify("delta"));
    assert_eq!(
        laptop
            .cli(&["sync", "a1", "delta", "--to", dest.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    stop(a).await;
    stop(b).await;
}

fn phone_src(peer: &Peer, name: &str, body: &str) -> PathBuf {
    let folder = peer.home().join("src").join(format!("{name}-edit"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: skill {name} for the test.\nlicense: MIT\n---\n\n# body\n{name}"),
    )
    .unwrap();
    std::fs::write(folder.join("notes.md"), body).unwrap();
    folder
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_gets_nothing_even_with_its_daemon_running() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let src = laptop.add("epsilon", &[("notes.md", "before removal\n")]);
    laptop.ok(&["add", src.to_str().unwrap()]);
    let a = start(&laptop).await;
    let b = start(&phone).await;
    let first = laptop.digest("epsilon").expect("digest");
    assert!(
        wait_for(
            || phone.digest("epsilon").as_deref() == Some(first.as_str()),
            30
        )
        .await
    );

    // Remove the phone while both daemons are running.
    laptop.ok(&["devices", "remove", &phone.id.id()]);

    let later = laptop.add("zeta", &[("notes.md", "after removal\n")]);
    laptop.ok(&["add", later.to_str().unwrap()]);
    // The phone may keep trying; it must never get the new skill.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(phone.digest("zeta"), None);
    assert!(laptop.verify("zeta"));

    // A notice from the removed device no longer verifies against this vault.
    let removed_vault = vault::require(&phone.p).expect("phone vault");
    let notice = p2p::make_notice(&removed_vault, &phone.id, "deadbeef").expect("notice");
    let current = vault::require(&laptop.p).expect("laptop vault");
    let error = p2p::read_notice(&current, &laptop.id, &notice)
        .expect_err("a notice from a removed device must be refused");
    assert!(
        error.msg.contains("removed") || error.msg.contains("did not verify"),
        "{}",
        error.msg
    );

    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_sends_only_the_file_that_changed() {
    let _serial = SERIAL.lock().await;
    let laptop = Peer::new("laptop");
    let phone = Peer::new("phone");
    pair(&laptop, &phone).await;

    let src = laptop.add(
        "eta",
        &[("notes.md", "notes v1\n"), ("references/one.md", "one\n")],
    );
    laptop.ok(&["add", src.to_str().unwrap()]);

    // First sync: everything travels.
    let serving = {
        let (p, id) = (laptop.p.clone(), laptop.id.clone());
        tokio::spawn(async move { p2p::serve(&p, &id, true, Duration::from_secs(30)).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    let first = p2p::sync_with(&phone.p, &phone.id, &laptop.id.id(), &[], true)
        .await
        .expect("first sync");
    serving.abort();
    assert_eq!(first.applied, vec!["eta".to_string()]);
    assert_eq!(first.needed, vec!["eta".to_string()]);

    // One file changes: only that file is on the wire, the other is reused.
    std::fs::write(src.join("notes.md"), "notes v2\n").unwrap();
    laptop.ok(&["update", src.to_str().unwrap()]);
    let serving = {
        let (p, id) = (laptop.p.clone(), laptop.id.clone());
        tokio::spawn(async move { p2p::serve(&p, &id, true, Duration::from_secs(30)).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    let second = p2p::sync_with(&phone.p, &phone.id, &laptop.id.id(), &[], true)
        .await
        .expect("second sync");
    serving.abort();
    assert_eq!(second.needed, vec!["eta".to_string()]);
    assert!(
        second.reused.contains(&"eta/references/one.md".to_string()),
        "reused: {:?}",
        second.reused
    );
    let whole = std::fs::read(src.join("notes.md")).unwrap().len() as u64
        + std::fs::read(src.join("references/one.md")).unwrap().len() as u64;
    assert!(
        second.received < whole,
        "only the changed file may travel: {} of {whole}",
        second.received
    );
    assert_eq!(phone.digest("eta"), laptop.digest("eta"));
    assert!(phone.verify("eta"));
}
