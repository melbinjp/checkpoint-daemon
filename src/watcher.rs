//! Event-driven Windows/cross-platform checkpoint daemon loop.
//! Uses OS file notifications (`notify`) with per-repo debouncing, live registry
//! reload, zero polling churn, OS kernel locking, and atomic heartbeat writes.

use crate::git_shadow::{
    create_shadow_snapshot, git_status_summary, list_checkpoint_refs, SnapshotOutcome,
};
use crate::redact::is_ignored_or_sensitive_rel;
use crate::registry::{
    acquire_repo_lock, load_registry, write_heartbeat, Heartbeat, InstanceLock, WatchedRepo,
};
use crate::store::{
    append_event, has_pending_events, ingest_events_jsonl_with_ctx, load_cursor,
    refresh_state_md_with_ctx, save_cursor, state_md_path, JournalEvent,
};
use crate::transcript::ingest_passive_transcripts_with_ctx;
use chrono::Utc;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct SweepStats {
    pub repos_checked: usize,
    pub snapshots_created: u64,
    pub events_ingested: u64,
    pub errors: Vec<String>,
}

fn strip_repo_prefix(repo: &Path, abs_path: &Path) -> Option<PathBuf> {
    let repo_raw = repo.to_string_lossy();
    let abs_raw = abs_path.to_string_lossy();
    let repo_clean = repo_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&repo_raw)
        .replace('\\', "/");
    let abs_clean = abs_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&abs_raw)
        .replace('\\', "/");
    let repo_trim = repo_clean.trim_end_matches('/');

    #[cfg(windows)]
    let matched = {
        let repo_lo = repo_trim.to_ascii_lowercase();
        let abs_lo = abs_clean.to_ascii_lowercase();
        if abs_lo == repo_lo {
            Some("")
        } else if abs_lo.starts_with(&format!("{repo_lo}/")) {
            Some(&abs_clean[repo_trim.len() + 1..])
        } else {
            None
        }
    };
    #[cfg(not(windows))]
    let matched = {
        if abs_clean == repo_trim {
            Some("")
        } else {
            abs_clean.strip_prefix(&format!("{repo_trim}/"))
        }
    };

    let rel_str = matched?;
    if rel_str.is_empty() {
        return None;
    }
    Some(PathBuf::from(rel_str))
}

fn is_watch_relevant(repo: &Path, abs_path: &Path) -> bool {
    let Some(rel) = strip_repo_prefix(repo, abs_path) else {
        return false;
    };
    let rel_posix = rel
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if rel_posix == ".checkpoints/events.jsonl"
        || rel_posix == ".git/head"
        || rel_posix == ".git/logs/head"
    {
        return true;
    }
    !is_ignored_or_sensitive_rel(&rel)
}

/// Process one repository under a per-repo OS lock:
/// 1. Snapshot FIRST when changes, HEAD moves, or pending `events.jsonl` receipts exist
///    (so `verify.py` PASS receipts always attach to the fresh verified snapshot ref).
/// 2. Ingest `events.jsonl` and optional passive transcripts using the fresh context.
/// 3. Refresh `.checkpoints/STATE.md` when state changed.
pub fn process_repo_once(
    entry: &WatchedRepo,
    reason: &str,
    take_snapshot: bool,
) -> Result<(bool, usize), String> {
    let repo = &entry.path;
    if !repo.is_dir() {
        return Err(format!("Watched directory missing: {}", repo.display()));
    }
    let _repo_guard = acquire_repo_lock(repo)?;

    let git = git_status_summary(repo);
    let mut cursor = load_cursor(repo);
    let mut head_moved = false;
    if git.is_git && !git.head_short.is_empty() && git.head_short != "unborn" {
        if !cursor.last_head.is_empty() && cursor.last_head != git.head_short {
            head_moved = true;
        }
        if cursor.last_head != git.head_short {
            cursor.last_head = git.head_short.clone();
            let _ = save_cursor(repo, &cursor);
        }
    }

    let pending_events = has_pending_events(repo);
    let mut snapped = false;
    let mut created_ref: Option<String> = None;

    if take_snapshot || head_moved || pending_events {
        match create_shadow_snapshot(repo, reason, entry.max_refs, false)? {
            SnapshotOutcome::Created {
                ref_name,
                file_count,
                ..
            } => {
                snapped = true;
                created_ref = Some(ref_name.clone());
                let summary = if head_moved {
                    format!(
                        "Commit {} on {} ({}): {} files snapshotted",
                        git.head_short, git.branch, git.head_subject, file_count
                    )
                } else {
                    format!("{reason} ({file_count} files)")
                };
                append_event(
                    repo,
                    JournalEvent {
                        ts: Utc::now().to_rfc3339(),
                        kind: if head_moved {
                            "working".to_string()
                        } else {
                            "snapshot".to_string()
                        },
                        actor: "chkd".to_string(),
                        branch: git.branch.clone(),
                        head: git.head_short.clone(),
                        dirty_count: git.dirty_files.len(),
                        snapshot_ref: Some(ref_name),
                        summary,
                        command: None,
                        exit_code: None,
                        failed_checks: Vec::new(),
                        next_action: None,
                    },
                )?;
            }
            SnapshotOutcome::Unchanged { .. } | SnapshotOutcome::NotGitRepo => {
                if head_moved {
                    append_event(
                        repo,
                        JournalEvent {
                            ts: Utc::now().to_rfc3339(),
                            kind: "working".to_string(),
                            actor: "chkd".to_string(),
                            branch: git.branch.clone(),
                            head: git.head_short.clone(),
                            dirty_count: git.dirty_files.len(),
                            snapshot_ref: None,
                            summary: format!(
                                "HEAD moved to {} on {} ({})",
                                git.head_short, git.branch, git.head_subject
                            ),
                            command: None,
                            exit_code: None,
                            failed_checks: Vec::new(),
                            next_action: None,
                        },
                    )?;
                }
            }
        }
    }

    let refs = list_checkpoint_refs(repo);
    let latest_ref = created_ref
        .as_deref()
        .or_else(|| refs.first().map(String::as_str));

    let mut ingested = ingest_events_jsonl_with_ctx(repo, &git, latest_ref)?;
    ingested += ingest_passive_transcripts_with_ctx(
        repo,
        entry.allow_transcripts,
        None,
        None,
        &git,
        latest_ref,
    )?;

    if snapped || ingested > 0 || head_moved || !state_md_path(repo).is_file() {
        refresh_state_md_with_ctx(repo, &git, &refs)?;
    }

    Ok((snapped, ingested))
}

/// Run a single deterministic pass over every registered repository (used by `--once` and tests).
pub fn run_once() -> Result<SweepStats, String> {
    let reg = load_registry();
    let mut stats = SweepStats {
        repos_checked: reg.repos.len(),
        ..Default::default()
    };
    let started = Utc::now().to_rfc3339();
    let mut last_error: Option<String> = None;

    for entry in &reg.repos {
        match process_repo_once(entry, "checkpoint sweep", true) {
            Ok((snapped, ingested)) => {
                if snapped {
                    stats.snapshots_created += 1;
                }
                stats.events_ingested += ingested as u64;
            }
            Err(err) => {
                last_error = Some(err.clone());
                stats.errors.push(err);
            }
        }
    }

    let now = Utc::now();
    let _ = write_heartbeat(&Heartbeat {
        pid: std::process::id(),
        started_at: started,
        last_tick: now.to_rfc3339(),
        last_tick_epoch: now.timestamp(),
        watched_count: reg.repos.len(),
        snapshots_taken: stats.snapshots_created,
        events_ingested: stats.events_ingested,
        last_error,
    });
    Ok(stats)
}

fn sync_watches(
    watcher: &mut RecommendedWatcher,
    active_paths: &mut HashSet<PathBuf>,
    repos: &[WatchedRepo],
) -> (Vec<PathBuf>, Option<String>) {
    let desired: HashSet<PathBuf> = repos.iter().map(|r| r.path.clone()).collect();
    let mut err_out: Option<String> = None;
    let mut newly_added: Vec<PathBuf> = Vec::new();

    for removed in active_paths
        .difference(&desired)
        .cloned()
        .collect::<Vec<_>>()
    {
        let _ = watcher.unwatch(&removed);
        active_paths.remove(&removed);
    }
    for added in desired
        .difference(active_paths)
        .cloned()
        .collect::<Vec<_>>()
    {
        if !added.is_dir() {
            continue;
        }
        match watcher.watch(&added, RecursiveMode::Recursive) {
            Ok(()) => {
                active_paths.insert(added.clone());
                newly_added.push(added);
            }
            Err(e) => {
                err_out = Some(format!("watch failed for {}: {e}", added.display()));
            }
        }
    }
    (newly_added, err_out)
}

fn record_notify_event(
    event: Event,
    repos: &[WatchedRepo],
    pending_dirty: &mut HashMap<PathBuf, Instant>,
) {
    // Ignore read-only Access notifications so Linux inotify never loops on daemon reads.
    if matches!(event.kind, EventKind::Access(_)) {
        return;
    }
    let now = Instant::now();
    for p in &event.paths {
        for entry in repos {
            if is_watch_relevant(&entry.path, p) {
                pending_dirty.insert(entry.path.clone(), now);
            }
        }
    }
}

/// Run the persistent event-driven checkpoint daemon loop.
pub fn run_daemon(debounce_ms: u64, tick_secs: u64) -> Result<(), String> {
    let _lock = InstanceLock::acquire()?;
    let started_at = Utc::now().to_rfc3339();
    let debounce = Duration::from_millis(debounce_ms.max(300));
    let tick_interval = Duration::from_secs(tick_secs.max(2));

    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            let _ = tx.send(res);
        },
        Config::default(),
    )
    .map_err(|e| format!("Failed creating OS file watcher: {e}"))?;

    let mut repos = load_registry().repos;
    let mut active_watches: HashSet<PathBuf> = HashSet::new();
    let (_initial_added, mut last_error) = sync_watches(&mut watcher, &mut active_watches, &repos);
    let mut pending_dirty: HashMap<PathBuf, Instant> = HashMap::new();
    let mut snapshots_taken: u64 = 0;
    let mut events_ingested: u64 = 0;

    // Initial baseline pass on startup.
    for entry in &repos {
        match process_repo_once(entry, "daemon startup baseline", true) {
            Ok((snapped, ing)) => {
                if snapped {
                    snapshots_taken += 1;
                }
                events_ingested += ing as u64;
            }
            Err(e) => last_error = Some(e),
        }
    }

    let mut last_tick = Instant::now();
    let emit_hb = |repos_len: usize, snaps: u64, ing: u64, err: &Option<String>| {
        let now = Utc::now();
        let _ = write_heartbeat(&Heartbeat {
            pid: std::process::id(),
            started_at: started_at.clone(),
            last_tick: now.to_rfc3339(),
            last_tick_epoch: now.timestamp(),
            watched_count: repos_len,
            snapshots_taken: snaps,
            events_ingested: ing,
            last_error: err.clone(),
        });
    };
    emit_hb(repos.len(), snapshots_taken, events_ingested, &last_error);

    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(event)) => {
                record_notify_event(event, &repos, &mut pending_dirty);
                // Drain burst events in one pass for tight coalescing.
                for _ in 0..256 {
                    match rx.try_recv() {
                        Ok(Ok(ev)) => record_notify_event(ev, &repos, &mut pending_dirty),
                        Ok(Err(e)) => last_error = Some(format!("Watcher error: {e}")),
                        Err(_) => break,
                    }
                }
            }
            Ok(Err(e)) => {
                last_error = Some(format!("Watcher error: {e}"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Flush repos whose quiet debounce window has elapsed.
        let now_inst = Instant::now();
        let ready: Vec<PathBuf> = pending_dirty
            .iter()
            .filter(|(_, ts)| now_inst.duration_since(**ts) >= debounce)
            .map(|(p, _)| p.clone())
            .collect();
        for path in ready {
            pending_dirty.remove(&path);
            if let Some(entry) = repos.iter().find(|r| r.path == path) {
                match process_repo_once(entry, "auto file-change checkpoint", true) {
                    Ok((snapped, ing)) => {
                        if snapped {
                            snapshots_taken += 1;
                        }
                        events_ingested += ing as u64;
                        last_error = None;
                    }
                    Err(e) => last_error = Some(e),
                }
            }
        }

        // Low-frequency maintenance tick: live-reload registry, poll receipts/transcripts, update heartbeat.
        if last_tick.elapsed() >= tick_interval {
            last_tick = Instant::now();
            repos = load_registry().repos;
            let (newly_added, werr) = sync_watches(&mut watcher, &mut active_watches, &repos);
            if let Some(err) = werr {
                last_error = Some(err);
            }
            let added_set: HashSet<PathBuf> = newly_added.into_iter().collect();
            for entry in &repos {
                let is_new = added_set.contains(&entry.path);
                let reason = if is_new {
                    "newly watched baseline"
                } else {
                    "periodic receipt check"
                };
                match process_repo_once(entry, reason, is_new) {
                    Ok((snapped, ing)) => {
                        if snapped {
                            snapshots_taken += 1;
                        }
                        events_ingested += ing as u64;
                    }
                    Err(e) => last_error = Some(e),
                }
            }
            emit_hb(repos.len(), snapshots_taken, events_ingested, &last_error);
            last_error = None;
        }
    }

    Ok(())
}
