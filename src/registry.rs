//! Global watched-project registry, OS-enforced file locks, atomic writes, and heartbeat.
//! Holds only watched directory paths and runtime metrics; project checkpoint
//! data stays strictly isolated inside each repository's own `.checkpoints/`.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedRepo {
    pub path: PathBuf,
    pub added_at: String,
    #[serde(default)]
    pub allow_transcripts: bool,
    #[serde(default = "default_max_refs")]
    pub max_refs: usize,
}

fn default_max_refs() -> usize {
    50
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub repos: Vec<WatchedRepo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub pid: u32,
    pub started_at: String,
    pub last_tick: String,
    pub last_tick_epoch: i64,
    pub watched_count: usize,
    pub snapshots_taken: u64,
    pub events_ingested: u64,
    pub last_error: Option<String>,
}

/// Resolve the daemon state directory (overridable via CHECKPOINT_DAEMON_HOME for tests).
pub fn state_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("CHECKPOINT_DAEMON_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("checkpoint-daemon");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("checkpoint-daemon");
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home).join(".checkpoint-daemon");
    }
    std::env::temp_dir().join("checkpoint-daemon")
}

pub fn registry_path() -> PathBuf {
    state_dir().join("registry.json")
}

pub fn registry_lock_path() -> PathBuf {
    state_dir().join("registry.lock")
}

pub fn heartbeat_path() -> PathBuf {
    state_dir().join("heartbeat.json")
}

pub fn lock_path() -> PathBuf {
    state_dir().join("daemon.lock")
}

pub fn log_path() -> PathBuf {
    state_dir().join("chkd.log")
}

/// Append a bounded diagnostic entry to `state_dir()/chkd.log`.
pub fn append_daemon_log(msg: &str) {
    let lp = log_path();
    if let Some(parent) = lp.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&lp) {
        if meta.len() > 64 * 1024 {
            let _ = fs::write(&lp, "");
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&lp) {
        let _ = writeln!(
            f,
            "{} [pid={}] {}",
            Utc::now().to_rfc3339(),
            std::process::id(),
            msg
        );
    }
}

/// Canonicalize a path and strip Windows verbatim prefix (`\\?\`) for clean matching.
pub fn normalize_path(path: &Path) -> Result<PathBuf, String> {
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("Cannot resolve path {}: {e}", path.display()))?;
    let s = canon.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        Ok(PathBuf::from(stripped))
    } else {
        Ok(canon)
    }
}

fn path_eq_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        s.trim_end_matches('/').to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.trim_end_matches('/').to_string()
    }
}

#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();

    let mut last_err = std::io::Error::other("MoveFileExW failed");
    for attempt in 0..6 {
        // SAFETY: Both pointers are valid NUL-terminated UTF-16 buffers alive for this call.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        last_err = std::io::Error::last_os_error();
        if attempt < 5 {
            thread::sleep(Duration::from_millis(15 * (attempt + 1)));
        }
    }
    Err(last_err)
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

/// Atomically replace `path` with `content` using a collision-free temp file in the same dir.
pub fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Path has no parent directory: {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    let base = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{base}.{}.{seq}.tmp", std::process::id()));

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("Failed creating temp {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("Failed writing temp {}: {e}", tmp.display()))?;
        let _ = f.sync_all();
    }

    if let Err(err) = replace_file_atomic(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Atomic replace {} failed: {err}", path.display()));
    }
    Ok(())
}

/// Exclusive cross-process file lock backed by OS kernel locks (`LockFileEx` / `flock`).
pub struct ExclusiveFileLock {
    _file: File,
}

impl ExclusiveFileLock {
    /// Acquire an exclusive lock, waiting up to `timeout` before returning an error.
    pub fn acquire_with_timeout(path: &Path, timeout: Duration) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create lock dir {}: {e}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| format!("Cannot open lock {}: {e}", path.display()))?;

        let deadline = std::time::Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("Timed out waiting for lock {}", path.display()));
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("Failed locking {}: {e}", path.display()));
                }
            }
        }
    }
}

/// Acquire the per-repository `.checkpoints/.lock` to serialize `chk` and `chkd` updates.
pub fn acquire_repo_lock(repo: &Path) -> Result<ExclusiveFileLock, String> {
    ExclusiveFileLock::acquire_with_timeout(
        &repo.join(".checkpoints").join(".lock"),
        Duration::from_secs(10),
    )
}

pub fn load_registry() -> Registry {
    let p = registry_path();
    let Ok(raw) = fs::read_to_string(&p) else {
        return Registry {
            version: 1,
            repos: Vec::new(),
        };
    };
    serde_json::from_str(&raw).unwrap_or(Registry {
        version: 1,
        repos: Vec::new(),
    })
}

pub fn save_registry(reg: &Registry) -> Result<(), String> {
    let text = serde_json::to_string_pretty(reg)
        .map_err(|e| format!("Failed serializing registry: {e}"))?
        + "\n";
    atomic_write(&registry_path(), &text)
}

pub fn add_watch(
    repo: &Path,
    allow_transcripts: bool,
    max_refs: usize,
) -> Result<(WatchedRepo, bool), String> {
    let norm = normalize_path(repo)?;
    if !norm.is_dir() {
        return Err(format!("Not a directory: {}", norm.display()));
    }
    let _guard =
        ExclusiveFileLock::acquire_with_timeout(&registry_lock_path(), Duration::from_secs(5))?;
    let key = path_eq_key(&norm);
    let mut reg = load_registry();
    reg.version = 1;
    if let Some(existing) = reg.repos.iter_mut().find(|r| path_eq_key(&r.path) == key) {
        existing.allow_transcripts = allow_transcripts;
        existing.max_refs = max_refs.max(5);
        let cloned = existing.clone();
        save_registry(&reg)?;
        return Ok((cloned, false));
    }
    let entry = WatchedRepo {
        path: norm,
        added_at: Utc::now().to_rfc3339(),
        allow_transcripts,
        max_refs: max_refs.max(5),
    };
    reg.repos.push(entry.clone());
    save_registry(&reg)?;
    Ok((entry, true))
}

pub fn remove_watch(repo: &Path) -> Result<bool, String> {
    let norm = normalize_path(repo).unwrap_or_else(|_| repo.to_path_buf());
    let _guard =
        ExclusiveFileLock::acquire_with_timeout(&registry_lock_path(), Duration::from_secs(5))?;
    let key = path_eq_key(&norm);
    let mut reg = load_registry();
    let before = reg.repos.len();
    reg.repos.retain(|r| path_eq_key(&r.path) != key);
    if reg.repos.len() == before {
        return Ok(false);
    }
    save_registry(&reg)?;
    Ok(true)
}

pub fn write_heartbeat(hb: &Heartbeat) -> Result<(), String> {
    let text = serde_json::to_string_pretty(hb)
        .map_err(|e| format!("Failed serializing heartbeat: {e}"))?
        + "\n";
    atomic_write(&heartbeat_path(), &text)
}

pub fn read_heartbeat() -> Option<Heartbeat> {
    let raw = fs::read_to_string(heartbeat_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Probe whether a live daemon currently holds the OS kernel lock on `daemon.lock`.
pub fn is_daemon_lock_held() -> bool {
    let lp = lock_path();
    if !lp.is_file() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lp) else {
        // On Windows, sharing violation also implies another process holds the file.
        return true;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

/// Check whether a process ID is currently alive on this host (fallback diagnostic).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let filter = format!("PID eq {pid}");
        let Ok(out) = std::process::Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return false;
        };
        let txt = String::from_utf8_lossy(&out.stdout);
        txt.contains(&format!("\"{pid}\""))
    }
    #[cfg(not(windows))]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
}

/// OS-enforced single-instance guard so scheduled restarts never spawn duplicate daemons
/// and crashes release the lock automatically via the OS kernel.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn acquire() -> Result<Self, String> {
        let lp = lock_path();
        if let Some(parent) = lp.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Cannot create state dir: {e}"))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lp)
            .map_err(|e| format!("Failed opening daemon lock {}: {e}", lp.display()))?;

        match file.try_lock() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                let _ = write!(file, "{}", std::process::id());
                let _ = file.flush();
                Ok(Self { _file: file })
            }
            Err(TryLockError::WouldBlock) => Err("Daemon already running (lock held)".to_string()),
            Err(TryLockError::Error(e)) => Err(format!(
                "Failed acquiring daemon lock {}: {e}",
                lp.display()
            )),
        }
    }
}
