//! State paths, JSON files, time and the action log.
//!
//! The layout matches the earlier Python implementation file for file, so an
//! existing registry keeps working: same `registry.json`, `agents.json`, `skills/`
//! and `log.jsonl` under the same root.

use serde_json::{Map, Value};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MARKER: &str = ".skill-manager.json";
pub const EXIT_OK: i32 = 0;
pub const EXIT_ERR: i32 = 1;
pub const EXIT_UNSAFE: i32 = 2;
pub const EXIT_REFUSED: i32 = 4;

/// A refusal with the exit code the CLI reports for it.
#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

impl Fail {
    pub fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }
    pub fn err<T>(code: i32, msg: impl Into<String>) -> Result<T, Fail> {
        Err(Self::new(code, msg))
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Fail {}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::new(EXIT_UNSAFE, e.to_string())
    }
}

impl From<serde_json::Error> for Fail {
    fn from(e: serde_json::Error) -> Self {
        Fail::new(EXIT_UNSAFE, format!("corrupt state file: {e}"))
    }
}

pub type R<T> = Result<T, Fail>;

/// UTC timestamp as `YYYY-MM-DDTHH:MM:SS+00:00`, the shape the log already uses.
pub fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[derive(Clone, Debug)]
pub struct Paths {
    pub root: PathBuf,
}

impl Paths {
    /// `--root`, else `SKILL_MANAGER_ROOT`, else `~/.local/share/skill-manager`.
    pub fn resolve(cli_root: Option<&str>) -> R<Self> {
        let root = match cli_root {
            Some(r) => r.to_string(),
            None => match std::env::var_os("SKILL_MANAGER_ROOT") {
                Some(v) => v.to_string_lossy().into_owned(),
                None => {
                    let home = std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."));
                    home.join(".local/share/skill-manager")
                        .to_string_lossy()
                        .into_owned()
                }
            },
        };
        let root = std::path::absolute(&root).map_err(|e| Fail::new(EXIT_UNSAFE, e.to_string()))?;
        Ok(Self { root })
    }

    pub fn registry(&self) -> PathBuf {
        self.root.join("registry.json")
    }
    pub fn agents(&self) -> PathBuf {
        self.root.join("agents.json")
    }
    pub fn store(&self) -> PathBuf {
        self.root.join("skills")
    }
    pub fn log(&self) -> PathBuf {
        self.root.join("log.jsonl")
    }
    /// Device identity, membership and vault keys (all of the P2P side).
    pub fn ident(&self) -> PathBuf {
        self.root.join("p2p")
    }
    pub fn seed(&self) -> PathBuf {
        self.ident().join("device.seed")
    }
    pub fn device(&self) -> PathBuf {
        self.ident().join("device.json")
    }
    pub fn vault(&self) -> PathBuf {
        self.ident().join("vault.json")
    }
    pub fn pending_pair(&self) -> PathBuf {
        self.ident().join("pairing.json")
    }
    /// Set while local changes still wait for a sync with the other members.
    pub fn pending(&self) -> PathBuf {
        self.ident().join("pending.json")
    }
    /// The running daemon announces itself here: pid and last heartbeat.
    pub fn daemon_info(&self) -> PathBuf {
        self.ident().join("daemon.json")
    }

    pub fn ensure_root(&self) -> R<()> {
        fs::create_dir_all(&self.root)?;
        restrict(&self.root, 0o700);
        Ok(())
    }
}

// --- state lock ------------------------------------------------------------

use std::cell::Cell;
use std::time::{Duration, Instant};

thread_local! {
    static LOCK_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// Held while one process reads and rewrites shared state, so the daemon and a
/// command never overwrite each other's read-modify-write. Reentrant in one
/// thread; a lock left by a dead process is taken over.
pub struct StateLock {
    dir: PathBuf,
    own: bool,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        LOCK_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        if self.own {
            let _ = fs::remove_file(self.dir.join("pid"));
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

fn lock_is_stale(dir: &Path) -> bool {
    let pid = fs::read_to_string(dir.join("pid"))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    match pid {
        Some(pid) => !Path::new(&format!("/proc/{pid}")).exists(),
        None => fs::metadata(dir)
            .and_then(|m| m.modified())
            .map(|t| {
                t.elapsed()
                    .map(|e| e > Duration::from_secs(10))
                    .unwrap_or(false)
            })
            .unwrap_or(true),
    }
}

pub fn lock(p: &Paths) -> R<StateLock> {
    let dir = p.root.join(".state.lock");
    if LOCK_DEPTH.with(Cell::get) > 0 {
        LOCK_DEPTH.with(|depth| depth.set(depth.get() + 1));
        return Ok(StateLock { dir, own: false });
    }
    let started = Instant::now();
    loop {
        match fs::create_dir(&dir) {
            Ok(()) => {
                let _ = fs::write(dir.join("pid"), std::process::id().to_string());
                LOCK_DEPTH.with(|depth| depth.set(1));
                return Ok(StateLock { dir, own: true });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if lock_is_stale(&dir) {
                    let _ = fs::remove_dir_all(&dir);
                    continue;
                }
                if started.elapsed() > Duration::from_secs(10) {
                    return Fail::err(
                        EXIT_UNSAFE,
                        format!(
                            "state is locked by another process ({}); try again",
                            dir.display()
                        ),
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Runs one read-modify-write of shared state under the lock.
pub fn with_lock<T>(p: &Paths, body: impl FnOnce() -> R<T>) -> R<T> {
    let _guard = lock(p)?;
    body()
}

/// Best effort: keep private state out of other accounts' reach.
pub fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

pub fn load_json(path: &Path, default: Value) -> R<Value> {
    if !path.exists() {
        return Ok(default);
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(default);
    }
    let value: Value = serde_json::from_str(&text)?;
    Ok(value)
}

/// Writes through a temporary file and a rename, so a crash never leaves half a
/// state file behind.
pub fn save_json(path: &Path, value: &Value) -> R<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn empty_registry() -> Value {
    let mut m = Map::new();
    m.insert("version".into(), Value::from(1));
    m.insert("skills".into(), Value::Object(Map::new()));
    Value::Object(m)
}

pub fn empty_agents() -> Value {
    let mut m = Map::new();
    m.insert("version".into(), Value::from(1));
    m.insert("agents".into(), Value::Object(Map::new()));
    Value::Object(m)
}

pub fn load_state(p: &Paths) -> R<(Value, Value)> {
    let reg = load_json(&p.registry(), empty_registry())?;
    let agents = load_json(&p.agents(), empty_agents())?;
    Ok((reg, agents))
}

/// One JSON line per action. Never carries a secret value: the caller passes a
/// reason string, never skill content.
pub fn log_event(p: &Paths, action: &str, result: &str, name: &str, agent: &str, detail: &str) {
    let mut row = Map::new();
    row.insert("at".into(), Value::from(now()));
    row.insert("action".into(), Value::from(action));
    row.insert("name".into(), Value::from(name));
    row.insert("agent".into(), Value::from(agent));
    row.insert("result".into(), Value::from(result));
    row.insert("detail".into(), Value::from(detail));
    let line = match serde_json::to_string(&Value::Object(row)) {
        Ok(l) => l,
        Err(_) => return,
    };
    let _ = fs::create_dir_all(&p.root);
    use std::io::Write;
    if let Ok(mut fh) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p.log())
    {
        let _ = writeln!(fh, "{line}");
    }
}
