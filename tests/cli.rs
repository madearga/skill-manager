//! Regression tests for the local commands: the same cases the earlier Python
//! suite covered, run against the Rust binary with an isolated root each time.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SECRET: &str = "SENTINEL-not-a-real-secret-9f3a2b";

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_skill-manager"))
}

struct Root {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl Root {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("state");
        Self { dir, root }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(binary())
            .arg("--root")
            .arg(&self.root)
            .args(args)
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .output()
            .expect("run the binary")
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.code() == Some(0),
            "expected success for {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn code(&self, args: &[&str]) -> i32 {
        self.run(args).status.code().unwrap_or(-1)
    }

    fn skill(
        &self,
        name: &str,
        description: &str,
        license: Option<&str>,
        files: &[(&str, &str)],
    ) -> PathBuf {
        let folder = self.dir.path().join("src").join(name.replace('/', "_"));
        fs::create_dir_all(&folder).unwrap();
        let mut front = format!("---\nname: {name}\n");
        if !description.is_empty() {
            front.push_str(&format!("description: {description}\n"));
        }
        if let Some(license) = license {
            front.push_str(&format!("license: {license}\n"));
        }
        front.push_str("---\n\n# body\n");
        fs::write(folder.join("SKILL.md"), front).unwrap();
        for (rel, body) in files {
            let path = folder.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, body).unwrap();
        }
        folder
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn add_list_verify_cycle() {
    let r = Root::new();
    let src = r.skill(
        "alpha",
        "Useful local skill.",
        Some("MIT"),
        &[
            ("references/notes.md", "hello\n"),
            ("scripts/run.sh", "#!/bin/sh\necho hi\n"),
        ],
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            src.join("scripts/run.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let added = r.run(&["add", src.to_str().unwrap(), "--source", "local:fixture"]);
    assert_eq!(added.status.code(), Some(0), "{}", text(&added));
    assert!(text(&added).contains("alpha"));

    let listed = r.ok(&["list"]);
    let listed = text(&listed);
    assert!(listed.contains("alpha") && listed.contains("MIT") && listed.contains("local:fixture"));

    let verified = r.ok(&["verify"]);
    assert!(text(&verified).contains("ok alpha"));

    let stored = r.root.join("skills/alpha/scripts/run.sh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            fs::metadata(&stored).unwrap().permissions().mode() & 0o100,
            0
        );
    }
    #[cfg(not(unix))]
    assert!(stored.exists());
}

#[test]
fn license_is_required() {
    let r = Root::new();
    let no_license = r.skill("nolicense", "d", None, &[]);
    let out = r.run(&["add", no_license.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out));
    assert!(text(&out).contains("no license"));

    let with_file = r.skill("withfile", "d", None, &[]);
    fs::write(with_file.join("LICENSE"), "Apache-2.0\n").unwrap();
    r.ok(&["add", with_file.to_str().unwrap()]);
    assert!(text(&r.ok(&["list"])).contains("Apache-2.0"));
}

#[test]
fn bad_names_and_descriptions_are_refused() {
    let r = Root::new();
    for bad in ["Bad_Name", "-lead", "a--b"] {
        let folder = r.skill(bad, "d", Some("MIT"), &[]);
        assert_eq!(r.code(&["add", folder.to_str().unwrap()]), 1, "{bad}");
    }
    let nodesc = r.skill("nodesc", "", Some("MIT"), &[]);
    assert_eq!(r.code(&["add", nodesc.to_str().unwrap()]), 1);
    let long = r.skill("longdesc", &"x".repeat(1025), Some("MIT"), &[]);
    assert_eq!(r.code(&["add", long.to_str().unwrap()]), 1);
}

#[test]
fn empty_folder_and_missing_skill_md_are_refused() {
    let r = Root::new();
    let empty = r.path().join("empty");
    fs::create_dir_all(empty.join("nested")).unwrap();
    assert_eq!(r.code(&["add", empty.to_str().unwrap()]), 2);
    let missing = r.path().join("noskillmd");
    fs::create_dir_all(&missing).unwrap();
    fs::write(missing.join("README.md"), "hi").unwrap();
    assert_eq!(r.code(&["add", missing.to_str().unwrap()]), 2);
}

#[test]
fn symlinks_are_refused() {
    let r = Root::new();
    let src = r.skill("linky", "d", Some("MIT"), &[]);
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hostname", src.join("leak.txt")).unwrap();
    let out = r.run(&["add", src.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("symlink"));
}

#[test]
fn path_traversal_name_is_refused() {
    let r = Root::new();
    let folder = r.skill("../escape", "d", Some("MIT"), &[]);
    assert_eq!(r.code(&["add", folder.to_str().unwrap()]), 1);
}

#[test]
fn tampering_blocks_verify_allow_and_sync() {
    let r = Root::new();
    let src = r.skill("beta", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "agent1", "beta"]);
    let dest = r.path().join("t1");
    r.ok(&["sync", "agent1", "beta", "--to", dest.to_str().unwrap()]);
    fs::write(
        dest.join("beta/SKILL.md"),
        "---\nname: beta\ndescription: hijacked\n---\n",
    )
    .unwrap();
    let stored = r.root.join("skills/beta/SKILL.md");
    let mut body = fs::read_to_string(&stored).unwrap();
    body.push_str("\nextra line\n");
    fs::write(&stored, body).unwrap();

    let verify = r.run(&["verify", "beta"]);
    assert_eq!(verify.status.code(), Some(2), "{}", text(&verify));
    assert!(text(&verify).contains("tamper"));
    assert_eq!(r.code(&["allow", "agent2", "beta"]), 2);
    let sync = r.run(&[
        "sync",
        "agent1",
        "beta",
        "--to",
        r.path().join("t2").to_str().unwrap(),
    ]);
    assert_eq!(sync.status.code(), Some(2));
}

#[test]
fn sync_does_not_touch_a_user_folder() {
    let r = Root::new();
    let src = r.skill("gamma", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "gamma"]);
    let dest = r.path().join("dest");
    let user = dest.join("gamma");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("mine.txt"), "user data\n").unwrap();
    let out = r.run(&["sync", "a1", "gamma", "--to", dest.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert_eq!(fs::read_dir(&user).unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(user.join("mine.txt")).unwrap(),
        "user data\n"
    );
}

#[test]
fn sync_twice_replaces_a_managed_copy() {
    let r = Root::new();
    let src = r.skill("delta", "d", Some("MIT"), &[("a.txt", "one\n")]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "delta"]);
    let dest = r.path().join("dest");
    r.ok(&["sync", "a1", "delta", "--to", dest.to_str().unwrap()]);
    r.ok(&["sync", "a1", "delta", "--to", dest.to_str().unwrap()]);
    assert!(dest.join("delta/.skill-manager.json").is_file());
}

#[test]
fn sync_refuses_a_modified_managed_copy() {
    let r = Root::new();
    let src = r.skill("epsilon", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "epsilon"]);
    let dest = r.path().join("dest");
    r.ok(&["sync", "a1", "epsilon", "--to", dest.to_str().unwrap()]);
    let mut body = fs::read_to_string(dest.join("epsilon/SKILL.md")).unwrap();
    body.push_str("edited\n");
    fs::write(dest.join("epsilon/SKILL.md"), body).unwrap();
    let out = r.run(&["sync", "a1", "epsilon", "--to", dest.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("not an unmodified managed copy"));
}

#[test]
fn sync_refuses_a_symlinked_target_folder() {
    let r = Root::new();
    let src = r.skill("zeta", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "zeta"]);
    #[cfg(unix)]
    {
        let real = r.path().join("real");
        fs::create_dir_all(&real).unwrap();
        let link = r.path().join("linkdir");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            r.code(&["sync", "a1", "zeta", "--to", link.to_str().unwrap()]),
            2
        );
    }
}

#[test]
fn sync_requires_an_allowance() {
    let r = Root::new();
    let src = r.skill("eta", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    let out = r.run(&[
        "sync",
        "a1",
        "eta",
        "--to",
        r.path().join("d").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("not allowed"));
}

#[test]
fn revoke_removes_only_managed_copies() {
    let r = Root::new();
    let src = r.skill("theta", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "theta"]);
    let dest = r.path().join("dest");
    r.ok(&["sync", "a1", "theta", "--to", dest.to_str().unwrap()]);
    let user = dest.join("my-skill");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("keep.md"), "mine\n").unwrap();

    r.ok(&["revoke", "a1", "theta"]);
    assert!(!dest.join("theta").exists());
    assert!(user.join("keep.md").is_file());
    assert_eq!(
        r.code(&["sync", "a1", "theta", "--to", dest.to_str().unwrap()]),
        2
    );
}

#[test]
fn revoke_keeps_a_modified_copy() {
    let r = Root::new();
    let src = r.skill("iota", "d", Some("MIT"), &[]);
    r.ok(&["add", src.to_str().unwrap()]);
    r.ok(&["allow", "a1", "iota"]);
    let dest = r.path().join("dest");
    r.ok(&["sync", "a1", "iota", "--to", dest.to_str().unwrap()]);
    let mut body = fs::read_to_string(dest.join("iota/SKILL.md")).unwrap();
    body.push_str("user edit\n");
    fs::write(dest.join("iota/SKILL.md"), body).unwrap();
    let out = r.ok(&["revoke", "a1", "iota"]);
    assert!(text(&out).contains("kept modified copy"));
    assert!(dest.join("iota/SKILL.md").is_file());
}

#[test]
fn update_revokes_the_old_allowance() {
    let r = Root::new();
    let first = r.skill("kappa", "d", Some("MIT"), &[("a.txt", "v1\n")]);
    r.ok(&["add", first.to_str().unwrap()]);
    r.ok(&["allow", "a1", "kappa"]);
    let dest = r.path().join("dest");
    r.ok(&["sync", "a1", "kappa", "--to", dest.to_str().unwrap()]);
    let old = text(&r.ok(&["verify", "kappa"]));

    fs::write(first.join("a.txt"), "v2\n").unwrap();
    r.ok(&["update", first.to_str().unwrap()]);
    assert_ne!(text(&r.ok(&["verify", "kappa"])), old);
    assert!(!dest.join("kappa").exists());
    assert_eq!(
        r.code(&["sync", "a1", "kappa", "--to", dest.to_str().unwrap()]),
        2
    );
    r.ok(&["allow", "a1", "kappa"]);
    r.ok(&["sync", "a1", "kappa", "--to", dest.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(dest.join("kappa/a.txt")).unwrap(),
        "v2\n"
    );
}

#[test]
fn the_secret_command_is_always_refused() {
    let r = Root::new();
    let out = r.run(&["secret", "show", "any"]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out));
    assert!(text(&out).contains("refused"));
}

#[test]
fn a_literal_credential_is_refused_and_never_logged() {
    let r = Root::new();
    let folder = r.skill("leaky", "d", Some("MIT"), &[]);
    let mut body = fs::read_to_string(folder.join("SKILL.md")).unwrap();
    body.push_str(&format!("\napi_key={SECRET}\n"));
    fs::write(folder.join("SKILL.md"), body).unwrap();
    let out = r.run(&["add", folder.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out));
    assert!(!text(&out).contains(SECRET));
    let log = r.root.join("log.jsonl");
    if log.exists() {
        assert!(!fs::read_to_string(log).unwrap().contains(SECRET));
    }
}

#[test]
fn a_private_key_block_is_refused() {
    let r = Root::new();
    let folder = r.skill("keyy", "d", Some("MIT"), &[]);
    fs::write(
        folder.join("notes.txt"),
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let out = r.run(&["add", folder.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out));
}

#[test]
fn an_environment_reference_is_allowed() {
    let r = Root::new();
    let folder = r.skill("refs", "d", Some("MIT"), &[]);
    let mut body = fs::read_to_string(folder.join("SKILL.md")).unwrap();
    body.push_str("\nUse the value of TOKEN from the environment.\n");
    fs::write(folder.join("SKILL.md"), body).unwrap();
    r.ok(&["add", folder.to_str().unwrap()]);
}
