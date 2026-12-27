//! Interactive CLI for `checkpoint-daemon` (`chk`).

use checkpoint_daemon::git_shadow::{
    create_shadow_snapshot, ensure_local_git_exclude, git_status_summary, list_checkpoint_refs,
    rollback_to_ref_with_force, SnapshotOutcome,
};
use checkpoint_daemon::redact::redact_secrets;
use checkpoint_daemon::registry::{
    acquire_repo_lock, add_watch, is_daemon_lock_held, is_pid_alive, load_registry, lock_path,
    normalize_path, read_heartbeat, remove_watch,
};
use checkpoint_daemon::store::{
    append_event, find_last_working_ref, ingest_events_jsonl, read_journal, refresh_state_md,
    JournalEvent,
};
use checkpoint_daemon::watcher::{run_daemon, run_once};
use chrono::Utc;
use clap::{Parser, Subcommand};
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "chk",
    version,
    about = "Hookless Rust checkpoint daemon and resumable state CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Register a repository for automatic hookless checkpointing (adds local .git/info/exclude)
    Watch {
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Enable read-only passive transcript tailing (still disabled on .private-project)
        #[arg(long)]
        transcripts: bool,
        /// Maximum shadow checkpoint refs to retain per repo
        #[arg(long, default_value_t = 50)]
        max_refs: usize,
    },
    /// Stop watching a repository
    Unwatch {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// List watched repositories
    List,
    /// Show daemon health plus one-glance status of every watched repository
    Status,
    /// Run any test/verify command, preserve live output & exit code, and record PASS/FAIL milestone
    Run {
        /// Repository directory (defaults to current directory)
        #[arg(short = 'C', long, default_value = ".")]
        dir: PathBuf,
        /// Actor label recorded in the checkpoint journal
        #[arg(long, default_value = "chk-run")]
        actor: String,
        /// Optional next action to store after the run
        #[arg(long)]
        next: Option<String>,
        /// Command and arguments to execute (pass after `--`)
        #[arg(required = true, last = true)]
        command: Vec<String>,
    },
    /// Take an immediate deduplicated shadow Git snapshot and refresh STATE.md
    Snapshot {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long, default_value = "manual checkpoint")]
        reason: String,
        #[arg(long)]
        force: bool,
    },
    /// Record an explicit attempt, failure, working milestone, decision, or handoff
    Record {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long, value_parser = ["attempt", "working", "failed", "decision", "handoff"])]
        kind: String,
        #[arg(long)]
        summary: String,
        #[arg(long, default_value = "agent")]
        actor: String,
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        exit_code: Option<i32>,
        #[arg(long)]
        next: Option<String>,
    },
    /// Ingest pending verification events, refresh, and print `.checkpoints/STATE.md`
    Resume {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Diff against (default) or safely restore (`--apply`) a shadow checkpoint ref
    Rollback {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long = "ref")]
        ref_name: Option<String>,
        #[arg(long)]
        last_working: bool,
        #[arg(long)]
        apply: bool,
        /// Override the >10 MB unbacked-file overwrite safety guard
        #[arg(long)]
        force: bool,
    },
    /// Check daemon liveness and heartbeat freshness
    Health {
        #[arg(long)]
        json: bool,
    },
    /// Run the daemon loop in the foreground (or `--once` for a single sweep)
    Daemon {
        #[arg(long, default_value_t = 2500)]
        debounce_ms: u64,
        #[arg(long, default_value_t = 10)]
        tick_secs: u64,
        #[arg(long)]
        once: bool,
    },
}

#[cfg(windows)]
fn resolve_command_program(program: &str) -> PathBuf {
    let p = Path::new(program);
    if p.is_absolute() || program.contains('\\') || program.contains('/') {
        return p.to_path_buf();
    }
    let has_ext = p.extension().is_some();
    if let Some(path_var) = std::env::var_os("PATH") {
        let exts: &[&str] = if has_ext {
            &[""]
        } else {
            &[".exe", ".cmd", ".bat", ".com"]
        };
        for dir in std::env::split_paths(&path_var) {
            for ext in exts {
                let candidate = dir.join(format!("{program}{ext}"));
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(program)
}

#[cfg(not(windows))]
fn resolve_command_program(program: &str) -> PathBuf {
    PathBuf::from(program)
}

fn daemon_health_summary() -> (String, String) {
    let Some(hb) = read_heartbeat() else {
        return ("OFFLINE".to_string(), "no heartbeat.json".to_string());
    };
    let age = Utc::now().timestamp() - hb.last_tick_epoch;
    let alive = if lock_path().is_file() {
        is_daemon_lock_held()
    } else {
        is_pid_alive(hb.pid)
    };
    let fresh = alive && (0..=90).contains(&age);
    let status = if fresh {
        "FRESH"
    } else if alive {
        "STALE"
    } else {
        "OFFLINE"
    };
    let detail = format!(
        "pid={} alive={} age={}s watched={} snapshots={} events={}",
        hb.pid, alive, age, hb.watched_count, hb.snapshots_taken, hb.events_ingested
    );
    (status.to_string(), detail)
}

fn run(cli: Cli) -> Result<i32, String> {
    match cli.cmd {
        Cmd::Watch {
            dir,
            transcripts,
            max_refs,
        } => {
            let (entry, created) = add_watch(&dir, transcripts, max_refs)?;
            let _guard = acquire_repo_lock(&entry.path)?;
            let added_exclude = ensure_local_git_exclude(&entry.path)?;
            let snap =
                create_shadow_snapshot(&entry.path, "watch initialized", entry.max_refs, false)?;
            let _ = ingest_events_jsonl(&entry.path);
            let _ = refresh_state_md(&entry.path)?;
            let status = if created { "WATCHING" } else { "UPDATED" };
            println!("{status}: {}", entry.path.display());
            if let SnapshotOutcome::Created { ref_name, .. } = snap {
                println!("SNAPSHOT: {ref_name}");
            }
            if added_exclude {
                println!(
                    "EXCLUDE: added '.checkpoints/' to local git info/exclude (zero repo diff)"
                );
            }
        }
        Cmd::Unwatch { dir } => {
            if remove_watch(&dir)? {
                println!("UNWATCHED: {}", dir.display());
            } else {
                println!("NOT_WATCHED: {}", dir.display());
            }
        }
        Cmd::List => {
            let reg = load_registry();
            if reg.repos.is_empty() {
                println!("No watched repositories. Run: chk watch <dir>");
                return Ok(0);
            }
            for r in &reg.repos {
                let refs = list_checkpoint_refs(&r.path).len();
                let git = git_status_summary(&r.path);
                println!(
                    "{} | branch={} head={} dirty={} refs={} transcripts={}",
                    r.path.display(),
                    git.branch,
                    git.head_short,
                    git.dirty_files.len(),
                    refs,
                    r.allow_transcripts
                );
            }
        }
        Cmd::Status => {
            let (d_status, d_detail) = daemon_health_summary();
            println!("DAEMON [{d_status}]: {d_detail}");
            let reg = load_registry();
            if reg.repos.is_empty() {
                println!("REPOS: none (opt any repo in with: chk watch <dir>)");
                return Ok(0);
            }
            for r in &reg.repos {
                let refs = list_checkpoint_refs(&r.path).len();
                let git = git_status_summary(&r.path);
                let events = read_journal(&r.path);
                let last_verdict = events
                    .iter()
                    .rev()
                    .find(|e| matches!(e.kind.as_str(), "working" | "failed"))
                    .map(|e| format!("[{}] {}", e.kind.to_uppercase(), e.summary))
                    .unwrap_or_else(|| "no verdict yet".to_string());
                println!(
                    "- {} | {}@{} dirty={} refs={} | {}",
                    r.path.display(),
                    git.branch,
                    git.head_short,
                    git.dirty_files.len(),
                    refs,
                    last_verdict
                );
            }
        }
        Cmd::Run {
            dir,
            actor,
            next,
            command,
        } => {
            let norm = normalize_path(&dir)?;
            let program = command
                .first()
                .ok_or_else(|| "Missing command after `--`.".to_string())?;
            let args = &command[1..];
            let cmd_display = redact_secrets(&command.join(" "));

            // Snapshot exact tree under test before spawning child, then release lock during run.
            {
                let _guard = acquire_repo_lock(&norm)?;
                let _ = ensure_local_git_exclude(&norm);
                let _ =
                    create_shadow_snapshot(&norm, &format!("pre-run: {cmd_display}"), 50, false);
            }

            let resolved = resolve_command_program(program);
            let started = Instant::now();
            let status = Command::new(&resolved)
                .args(args)
                .current_dir(&norm)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| format!("Failed executing '{}': {e}", program))?;
            let elapsed_ms = started.elapsed().as_millis();
            let code = status.code().unwrap_or(1);

            {
                let _guard = acquire_repo_lock(&norm)?;
                let snap_ref = match create_shadow_snapshot(
                    &norm,
                    &format!("post-run (exit {code}): {cmd_display}"),
                    50,
                    false,
                ) {
                    Ok(SnapshotOutcome::Created { ref_name, .. }) => Some(ref_name),
                    _ => list_checkpoint_refs(&norm).into_iter().next(),
                };
                let git = git_status_summary(&norm);
                let (kind, summary) = if code == 0 {
                    (
                        "working".to_string(),
                        format!("PASS ({elapsed_ms}ms): {cmd_display}"),
                    )
                } else {
                    (
                        "failed".to_string(),
                        format!("FAIL (exit {code}, {elapsed_ms}ms): {cmd_display}"),
                    )
                };
                append_event(
                    &norm,
                    JournalEvent {
                        ts: Utc::now().to_rfc3339(),
                        kind,
                        actor,
                        branch: git.branch,
                        head: git.head_short,
                        dirty_count: git.dirty_files.len(),
                        snapshot_ref: snap_ref,
                        summary,
                        command: Some(cmd_display),
                        exit_code: Some(code),
                        failed_checks: Vec::new(),
                        next_action: next,
                    },
                )?;
                refresh_state_md(&norm)?;
            }
            return Ok(code);
        }
        Cmd::Snapshot { dir, reason, force } => {
            let norm = normalize_path(&dir)?;
            let _guard = acquire_repo_lock(&norm)?;
            let _ = ensure_local_git_exclude(&norm);
            let outcome = create_shadow_snapshot(&norm, &reason, 50, force)?;
            let git = git_status_summary(&norm);
            match outcome {
                SnapshotOutcome::Created {
                    ref_name,
                    file_count,
                    ..
                } => {
                    append_event(
                        &norm,
                        JournalEvent {
                            ts: Utc::now().to_rfc3339(),
                            kind: "snapshot".to_string(),
                            actor: "chk".to_string(),
                            branch: git.branch,
                            head: git.head_short,
                            dirty_count: git.dirty_files.len(),
                            snapshot_ref: Some(ref_name.clone()),
                            summary: format!("{reason} ({file_count} files)"),
                            command: None,
                            exit_code: None,
                            failed_checks: Vec::new(),
                            next_action: None,
                        },
                    )?;
                    refresh_state_md(&norm)?;
                    println!("CREATED: {ref_name} ({file_count} files)");
                }
                SnapshotOutcome::Unchanged { tree_oid } => {
                    refresh_state_md(&norm)?;
                    println!("UNCHANGED: tree {tree_oid}");
                }
                SnapshotOutcome::NotGitRepo => {
                    refresh_state_md(&norm)?;
                    println!(
                        "NOTE: {} is not a git repository; updated STATE.md only.",
                        norm.display()
                    );
                }
            }
        }
        Cmd::Record {
            dir,
            kind,
            summary,
            actor,
            command,
            exit_code,
            next,
        } => {
            let norm = normalize_path(&dir)?;
            let _guard = acquire_repo_lock(&norm)?;
            let _ = ensure_local_git_exclude(&norm);
            let snap_ref = match create_shadow_snapshot(&norm, &summary, 50, false) {
                Ok(SnapshotOutcome::Created { ref_name, .. }) => Some(ref_name),
                _ => list_checkpoint_refs(&norm).into_iter().next(),
            };
            let git = git_status_summary(&norm);
            append_event(
                &norm,
                JournalEvent {
                    ts: Utc::now().to_rfc3339(),
                    kind: kind.clone(),
                    actor,
                    branch: git.branch,
                    head: git.head_short,
                    dirty_count: git.dirty_files.len(),
                    snapshot_ref: snap_ref,
                    summary,
                    command,
                    exit_code,
                    failed_checks: Vec::new(),
                    next_action: next,
                },
            )?;
            refresh_state_md(&norm)?;
            println!("RECORDED [{kind}] in {}", norm.display());
        }
        Cmd::Resume { dir } => {
            let norm = normalize_path(&dir)?;
            let _guard = acquire_repo_lock(&norm)?;
            let _ = ensure_local_git_exclude(&norm);
            let _ = ingest_events_jsonl(&norm)?;
            let md = refresh_state_md(&norm)?;
            print!("{md}");
        }
        Cmd::Rollback {
            dir,
            ref_name,
            last_working,
            apply,
            force,
        } => {
            let norm = normalize_path(&dir)?;
            let _guard = acquire_repo_lock(&norm)?;
            let target_ref = if let Some(r) = ref_name {
                r
            } else if last_working {
                find_last_working_ref(&norm).ok_or_else(|| {
                    "No verified working checkpoint ref found in journal.".to_string()
                })?
            } else {
                list_checkpoint_refs(&norm)
                    .into_iter()
                    .next()
                    .ok_or_else(|| "No shadow checkpoint refs exist yet.".to_string())?
            };
            let out = rollback_to_ref_with_force(&norm, &target_ref, apply, 50, force)?;
            if apply {
                let git = git_status_summary(&norm);
                append_event(
                    &norm,
                    JournalEvent {
                        ts: Utc::now().to_rfc3339(),
                        kind: "handoff".to_string(),
                        actor: "chk".to_string(),
                        branch: git.branch,
                        head: git.head_short,
                        dirty_count: git.dirty_files.len(),
                        snapshot_ref: Some(target_ref),
                        summary: out.clone(),
                        command: None,
                        exit_code: Some(0),
                        failed_checks: Vec::new(),
                        next_action: None,
                    },
                )?;
                refresh_state_md(&norm)?;
            }
            println!("{out}");
        }
        Cmd::Health { json } => {
            let Some(hb) = read_heartbeat() else {
                if json {
                    println!(r#"{{"status":"OFFLINE","detail":"no heartbeat.json"}}"#);
                } else {
                    println!("OFFLINE: no heartbeat.json");
                }
                return Err("daemon offline".to_string());
            };
            let age = Utc::now().timestamp() - hb.last_tick_epoch;
            let alive = if lock_path().is_file() {
                is_daemon_lock_held()
            } else {
                is_pid_alive(hb.pid)
            };
            let fresh = alive && (0..=90).contains(&age);
            let status = if fresh {
                "FRESH"
            } else if alive {
                "STALE"
            } else {
                "OFFLINE"
            };
            if json {
                let payload = serde_json::json!({
                    "status": status,
                    "pid": hb.pid,
                    "alive": alive,
                    "age_secs": age,
                    "watched_count": hb.watched_count,
                    "snapshots_taken": hb.snapshots_taken,
                    "events_ingested": hb.events_ingested,
                    "last_error": hb.last_error,
                });
                println!("{payload}");
            } else {
                println!(
                    "{status}: pid={} alive={} age={}s watched={} snapshots={} events={}",
                    hb.pid, alive, age, hb.watched_count, hb.snapshots_taken, hb.events_ingested
                );
            }
            if !fresh {
                return Err(format!("daemon status {status}"));
            }
        }
        Cmd::Daemon {
            debounce_ms,
            tick_secs,
            once,
        } => {
            if once {
                let stats = run_once()?;
                println!(
                    "SWEEP: repos={} snapshots={} events={} errors={}",
                    stats.repos_checked,
                    stats.snapshots_created,
                    stats.events_ingested,
                    stats.errors.len()
                );
                if !stats.errors.is_empty() {
                    for e in &stats.errors {
                        eprintln!("ERR: {e}");
                    }
                    return Err("one or more repos failed sweep".to_string());
                }
            } else {
                run_daemon(debounce_ms, tick_secs)?;
            }
        }
    }
    Ok(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}
