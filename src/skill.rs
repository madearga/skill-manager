//! Skill folders: validation, pinning, managed copies and secret refusal.

use crate::state::{restrict, Fail, Paths, EXIT_ERR, EXIT_REFUSED, EXIT_UNSAFE, MARKER};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: [&str; 3] = [".git", "node_modules", ".skill-manager"];

/// `a-z`, `0-9` and single `-`, at most 64 characters.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 64 || b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dash = false;
    for &c in b {
        if c == b'-' {
            if prev_dash {
                return false;
            }
            prev_dash = true;
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
            prev_dash = false;
        } else {
            return false;
        }
    }
    true
}

pub fn sha256_file(path: &Path) -> Result<String, Fail> {
    let bytes = fs::read(path)?;
    Ok(hex(&Sha256::digest(&bytes)))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// One digest over every pinned file, in sorted order.
pub fn combined_digest(files: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (rel, sum) in files {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(sum.as_bytes());
        h.update(b"\n");
    }
    hex(&h.finalize())
}

pub fn check_rel(rel: &str) -> Result<(), Fail> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return Fail::err(EXIT_UNSAFE, format!("unsafe path in skill: {rel:?}"));
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Fail::err(EXIT_UNSAFE, format!("path traversal in skill: {rel:?}"));
        }
    }
    Ok(())
}

/// `{relative path: sha256}` for the folder. Refuses symlinks and anything that
/// is not a regular file.
pub fn scan_tree(base: &Path) -> Result<BTreeMap<String, String>, Fail> {
    let mut files = BTreeMap::new();
    walk(base, base, &mut files)?;
    if files.is_empty() {
        return Fail::err(EXIT_UNSAFE, "skill folder is empty");
    }
    Ok(files)
}

fn walk(base: &Path, dir: &Path, files: &mut BTreeMap<String, String>) -> Result<(), Fail> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(base)
            .map_err(|_| Fail::new(EXIT_UNSAFE, "skipped a path outside the skill folder"))?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_symlink() {
            return Fail::err(EXIT_UNSAFE, format!("symlink refused: {rel}"));
        }
        if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(base, &path, files)?;
            continue;
        }
        if !meta.is_file() {
            return Fail::err(EXIT_UNSAFE, format!("not a regular file: {rel}"));
        }
        if rel == MARKER || rel.is_empty() {
            continue;
        }
        check_rel(&rel)?;
        files.insert(rel, sha256_file(&path)?);
    }
    Ok(())
}

fn frontmatter_lines(text: &str) -> Result<Vec<&str>, Fail> {
    let mut lines = text.lines();
    match lines.next() {
        Some(first) if first.trim() == "---" => {}
        _ => return Fail::err(EXIT_UNSAFE, "SKILL.md has no frontmatter block"),
    }
    let rest: Vec<&str> = lines.collect();
    match rest.iter().position(|l| l.trim() == "---") {
        Some(end) => Ok(rest[..end].to_vec()),
        None => Fail::err(EXIT_UNSAFE, "SKILL.md frontmatter is not closed"),
    }
}

/// Minimal frontmatter reader: `key: value`, quoted values, and `|`/`>` blocks.
fn parse_frontmatter(lines: &[&str]) -> Map<String, Value> {
    let mut data = Map::new();
    let mut block: Option<(String, Vec<String>)> = None;
    let flush = |block: &mut Option<(String, Vec<String>)>, data: &mut Map<String, Value>| {
        if let Some((key, parts)) = block.take() {
            let joined: Vec<&str> = parts
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            data.insert(key, Value::from(joined.join(" ")));
        }
    };
    for line in lines {
        if block.is_some() {
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some((_, parts)) = block.as_mut() {
                    parts.push(line.to_string());
                }
                continue;
            }
            flush(&mut block, &mut data);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_string();
        let value = value.trim();
        if matches!(value, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
            block = Some((key, Vec::new()));
            continue;
        }
        let value = if value.len() >= 2 {
            let bytes = value.as_bytes();
            if bytes[0] == bytes[value.len() - 1] && (bytes[0] == b'\'' || bytes[0] == b'"') {
                &value[1..value.len() - 1]
            } else {
                value
            }
        } else {
            value
        };
        data.insert(key, Value::from(value));
    }
    flush(&mut block, &mut data);
    data
}

fn license_from_folder(folder: &Path) -> Option<String> {
    for name in [
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
    ] {
        let path = folder.join(name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_file() {
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Some(line) = text.lines().find(|l| !l.trim().is_empty()) {
                        return Some(line.trim().chars().take(200).collect());
                    }
                }
            }
        }
    }
    None
}

/// Refuses private key blocks anywhere and literal credentials in Markdown. The
/// manager never stores, shows or forwards a secret value.
fn scan_secrets(folder: &Path, files: &BTreeMap<String, String>) -> Result<(), Fail> {
    for rel in files.keys() {
        let Ok(text) = fs::read_to_string(folder.join(rel)) else {
            continue;
        };
        if text.contains("BEGIN ") && text.contains("PRIVATE KEY-----") {
            return Fail::err(
                EXIT_REFUSED,
                format!(
                    "refused: private key block in {rel}; the registry never stores secret values"
                ),
            );
        }
        if rel.to_ascii_lowercase().ends_with(".md") && has_literal_secret(&text) {
            return Fail::err(
                EXIT_REFUSED,
                format!(
                    "refused: literal credential in {rel}; use an environment variable name \
                     or a reference, and set the value outside the manager"
                ),
            );
        }
    }
    Ok(())
}

/// `api_key=…`, `token: "…"` and similar, with a value long enough to be real.
fn has_literal_secret(text: &str) -> bool {
    const KEYS: [&str; 7] = [
        "api_key", "apikey", "api-key", "secret", "token", "password", "passwd",
    ];
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    for key in KEYS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(key) {
            let start = from + pos;
            let end = start + key.len();
            let bounded_before = start == 0 || !word(bytes[start - 1]);
            let mut i = end;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            let bounded_after = i >= bytes.len() || !word(bytes[i]);
            if bounded_before
                && bounded_after
                && i < bytes.len()
                && (bytes[i] == b':' || bytes[i] == b'=')
            {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    j += 1;
                }
                let value: Vec<u8> = bytes[j..]
                    .iter()
                    .copied()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b'/' | b'+' | b'_' | b'-')
                    })
                    .collect();
                if value.len() >= 16 {
                    return true;
                }
            }
            from = end;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct Source {
    pub name: String,
    pub description: String,
    pub license: String,
    pub files: BTreeMap<String, String>,
    pub digest: String,
}

/// Reads one skill folder and refuses anything that is not safe to store.
pub fn inspect_source(folder: &Path, cli_license: Option<&str>) -> Result<Source, Fail> {
    let folder = std::path::absolute(folder).map_err(|e| Fail::new(EXIT_UNSAFE, e.to_string()))?;
    match fs::symlink_metadata(&folder) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Fail::err(EXIT_UNSAFE, "refused: skill folder is a symlink")
        }
        Ok(meta) if meta.is_dir() => {}
        _ => return Fail::err(EXIT_ERR, format!("not a folder: {}", folder.display())),
    }
    let skill_md = folder.join("SKILL.md");
    match fs::symlink_metadata(&skill_md) {
        Ok(meta) if meta.is_file() => {}
        _ => return Fail::err(EXIT_UNSAFE, "refused: SKILL.md missing or a symlink"),
    }
    let text = fs::read_to_string(&skill_md)?;
    let meta = parse_frontmatter(&frontmatter_lines(&text)?);
    let get = |k: &str| {
        meta.get(k)
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let name = get("name");
    let description = get("description");
    if !valid_name(&name) {
        return Fail::err(
            EXIT_ERR,
            format!(
                "invalid skill name {name:?}: use a-z, 0-9, '-', max 64, no leading, \
                 trailing or double '-'"
            ),
        );
    }
    if description.is_empty() {
        return Fail::err(EXIT_ERR, "frontmatter description is required");
    }
    if description.chars().count() > 1024 {
        return Fail::err(
            EXIT_ERR,
            "frontmatter description is longer than 1024 characters",
        );
    }
    let license = cli_license
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let l = get("license");
            if l.is_empty() {
                None
            } else {
                Some(l)
            }
        })
        .or_else(|| license_from_folder(&folder));
    let Some(license) = license else {
        return Fail::err(
            EXIT_REFUSED,
            "refused: no license. Add 'license:' to the frontmatter, a LICENSE file, or pass --license",
        );
    };
    let files = scan_tree(&folder)?;
    scan_secrets(&folder, &files)?;
    let digest = combined_digest(&files);
    Ok(Source {
        name,
        description,
        license,
        files,
        digest,
    })
}

/// Copies a folder into `dest`, which must not exist yet. No symlinks, modes kept
/// as `0755` or `0644` so a copy never carries an unexpected bit.
pub fn copy_managed(src: &Path, dest: &Path) -> Result<(), Fail> {
    fs::create_dir_all(dest)?;
    copy_walk(src, src, dest)
}

fn copy_walk(base: &Path, dir: &Path, dest: &Path) -> Result<(), Fail> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let name = entry.file_name();
        let rel = path
            .strip_prefix(base)
            .map_err(|_| Fail::new(EXIT_UNSAFE, "skipped a path outside the skill folder"))?
            .to_path_buf();
        if meta.file_type().is_symlink() {
            return Fail::err(
                EXIT_UNSAFE,
                format!("symlink appeared during copy: {}", rel.display()),
            );
        }
        if meta.is_dir() {
            if SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                continue;
            }
            fs::create_dir_all(dest.join(&rel))?;
            copy_walk(base, &path, dest)?;
            continue;
        }
        if !meta.is_file() {
            return Fail::err(
                EXIT_UNSAFE,
                format!("not a regular file: {}", rel.display()),
            );
        }
        if let Some(parent) = dest.join(&rel).parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&path, dest.join(&rel))?;
        let executable = executable(&meta);
        restrict(&dest.join(&rel), if executable { 0o755 } else { 0o644 });
    }
    Ok(())
}

fn executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

pub fn marker_value(name: &str, digest: &str) -> Value {
    let mut m = Map::new();
    m.insert("managed".into(), Value::from(true));
    m.insert("name".into(), Value::from(name));
    m.insert("digest".into(), Value::from(digest));
    Value::Object(m)
}

pub fn write_marker(dest: &Path, name: &str, digest: &str) -> Result<(), Fail> {
    let mut text = serde_json::to_string(&marker_value(name, digest))?;
    text.push('\n');
    fs::write(dest.join(MARKER), text)?;
    Ok(())
}

/// True only if `dest` still holds exactly the pinned files of this skill.
pub fn target_matches(dest: &Path, name: &str, files: &BTreeMap<String, String>) -> bool {
    let Ok(meta) = fs::symlink_metadata(dest) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    let marker = dest.join(MARKER);
    let Ok(mmeta) = fs::symlink_metadata(&marker) else {
        return false;
    };
    if !mmeta.is_file() || mmeta.file_type().is_symlink() {
        return false;
    }
    let Ok(text) = fs::read_to_string(&marker) else {
        return false;
    };
    let Ok(Value::Object(data)) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    if data.get("managed") != Some(&Value::from(true))
        || data.get("name").and_then(Value::as_str) != Some(name)
    {
        return false;
    }
    match scan_tree(dest) {
        Ok(found) => &found == files,
        Err(_) => false,
    }
}

pub fn store_copy(src: &Path, p: &Paths, name: &str) -> Result<(), Fail> {
    fs::create_dir_all(p.store())?;
    let tmp = p
        .store()
        .join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let content = tmp.join("content");
    let result = copy_managed(src, &content).and_then(|()| {
        let dest = p.store().join(name);
        if dest.exists() {
            fs::remove_dir_all(&dest)?;
        }
        fs::rename(&content, &dest)?;
        Ok(())
    });
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// Recomputes every pin and fails closed.
pub fn verify_skill(p: &Paths, name: &str, entry: &Map<String, Value>) -> Result<(), Fail> {
    let src = p.store().join(name);
    if !src.is_dir() {
        return Fail::err(EXIT_UNSAFE, format!("stored copy of {name} is missing"));
    }
    let files = scan_tree(&src)?;
    let pinned = files_of(entry);
    if files != pinned {
        let mut changed: Vec<String> = files
            .keys()
            .chain(pinned.keys())
            .filter(|k| files.get(*k) != pinned.get(*k))
            .cloned()
            .collect();
        changed.sort();
        changed.dedup();
        return Fail::err(
            EXIT_UNSAFE,
            format!("tamper detected in {name}: {}", changed.join(", ")),
        );
    }
    if combined_digest(&files)
        != entry
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
    {
        return Fail::err(EXIT_UNSAFE, format!("digest mismatch for {name}"));
    }
    Ok(())
}

pub fn files_of(entry: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(map)) = entry.get("files") {
        for (rel, sum) in map {
            if let Some(sum) = sum.as_str() {
                out.insert(rel.clone(), sum.to_string());
            }
        }
    }
    out
}

pub fn files_value(files: &BTreeMap<String, String>) -> Value {
    let mut m = Map::new();
    for (rel, sum) in files {
        m.insert(rel.clone(), Value::from(sum.clone()));
    }
    Value::Object(m)
}

pub fn skill_entry(src: &Source, source: &str, added_at: &str) -> Map<String, Value> {
    let mut e = Map::new();
    e.insert("name".into(), Value::from(src.name.clone()));
    e.insert("description".into(), Value::from(src.description.clone()));
    e.insert("license".into(), Value::from(src.license.clone()));
    e.insert("digest".into(), Value::from(src.digest.clone()));
    e.insert("files".into(), files_value(&src.files));
    e.insert("source".into(), Value::from(source.to_string()));
    e.insert("added_at".into(), Value::from(added_at.to_string()));
    e.insert("updated_at".into(), Value::from(added_at.to_string()));
    e
}

/// Drops allowances and deletes only the copies that still match the pin.
pub fn drop_targets(
    agents: &mut Value,
    name: &str,
    files: &BTreeMap<String, String>,
    only: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    let Some(map) = agents.get_mut("agents").and_then(Value::as_object_mut) else {
        return (removed, kept);
    };
    let who: Vec<String> = match only {
        Some(agent) => vec![agent.to_string()],
        None => map.keys().cloned().collect(),
    };
    for agent in who {
        let Some(rec) = map.get_mut(&agent).and_then(Value::as_object_mut) else {
            continue;
        };
        let dests: Vec<String> = rec
            .get("targets")
            .and_then(|t| t.get(name))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        for dest in dests {
            let path = PathBuf::from(&dest);
            if target_matches(&path, name, files) {
                if fs::remove_dir_all(&path).is_ok() {
                    removed.push(dest);
                } else {
                    kept.push(dest);
                }
            } else {
                kept.push(dest);
            }
        }
        if let Some(t) = rec.get_mut("targets").and_then(Value::as_object_mut) {
            t.remove(name);
        }
        if let Some(a) = rec.get_mut("allowed").and_then(Value::as_object_mut) {
            a.remove(name);
        }
    }
    (removed, kept)
}

pub fn remove_dir_if_exists(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

pub fn store_path(p: &Paths, name: &str) -> PathBuf {
    p.store().join(name)
}
