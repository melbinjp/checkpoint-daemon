//! Per-project `.checkpoints/` store: append-only `journal.jsonl`,
//! `events.jsonl` verification ingestion, cursor state, and `< 4 KB` `STATE.md`.

use crate::git_shadow::{git_status_summary, list_checkpoint_refs, GitSummary};
use crate::redact::redact_secrets;
use crate::registry::atomic_write;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MAX_STATE_BYTES: usize = 3800;
const MAX_INGEST_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024;
const COMPACT_KEEP_EVENTS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvent {
    pub ts: String,
    pub kind: String,
    pub actor: String,
    pub branch: String,
    pub head: String,
    pub dirty_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_ref: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoCursor {
    pub events_offset: u64,
    #[serde(default)]
    pub last_head: String,
    #[serde(default)]
    pub transcript_offsets: HashMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct IncomingEvent {
    #[serde(default)]
    ts: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    failed_checks: Vec<String>,
    #[serde(default)]
    next_action: Option<String>,
}

pub fn checkpoints_dir(repo: &Path) -> PathBuf {
    repo.join(".checkpoints")
}

pub fn journal_path(repo: &Path) -> PathBuf {
    checkpoints_dir(repo).join("journal.jsonl")
}

pub fn events_path(repo: &Path) -> PathBuf {
    checkpoints_dir(repo).join("events.jsonl")
}

pub fn cursor_path(repo: &Path) -> PathBuf {
    checkpoints_dir(repo).join("cursor.json")
}

pub fn state_md_path(repo: &Path) -> PathBuf {
    checkpoints_dir(repo).join("STATE.md")
}

pub fn ensure_checkpoints_dir(repo: &Path) -> Result<PathBuf, String> {
    let dir = checkpoints_dir(repo);
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    Ok(dir)
}

pub fn load_cursor(repo: &Path) -> RepoCursor {
    let Ok(raw) = fs::read_to_string(cursor_path(repo)) else {
        return RepoCursor::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_cursor(repo: &Path, cursor: &RepoCursor) -> Result<(), String> {
    ensure_checkpoints_dir(repo)?;
    let text = serde_json::to_string_pretty(cursor)
        .map_err(|e| format!("Failed serializing cursor: {e}"))?
        + "\n";
    atomic_write(&cursor_path(repo), &text)
}

/// Return true if `.checkpoints/events.jsonl` has unconsumed bytes waiting to be ingested.
pub fn has_pending_events(repo: &Path) -> bool {
    let ep = events_path(repo);
    let Ok(meta) = fs::metadata(&ep) else {
        return false;
    };
    let cursor = load_cursor(repo);
    meta.len() > 0 && meta.len() != cursor.events_offset
}

fn clean_field(s: &str, max_len: usize) -> String {
    let single = redact_secrets(s)
        .replace(['\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if single.chars().count() <= max_len {
        single
    } else {
        let truncated: String = single.chars().take(max_len.saturating_sub(3)).collect();
        format!("{truncated}...")
    }
}

fn compact_journal_if_needed(repo: &Path) {
    let jp = journal_path(repo);
    let Ok(meta) = fs::metadata(&jp) else {
        return;
    };
    if meta.len() <= MAX_JOURNAL_BYTES {
        return;
    }
    let events = read_journal(repo);
    let keep_start = events.len().saturating_sub(COMPACT_KEEP_EVENTS);
    let mut out = String::new();
    for ev in &events[keep_start..] {
        if let Ok(line) = serde_json::to_string(ev) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    let _ = atomic_write(&jp, &out);
}

/// Append one redacted event line to `<repo>/.checkpoints/journal.jsonl`.
pub fn append_event(repo: &Path, mut ev: JournalEvent) -> Result<(), String> {
    ensure_checkpoints_dir(repo)?;
    ev.summary = clean_field(&ev.summary, 240);
    ev.command = ev.command.map(|c| clean_field(&c, 180));
    ev.next_action = ev.next_action.map(|n| clean_field(&n, 200));
    ev.failed_checks = ev
        .failed_checks
        .into_iter()
        .take(10)
        .map(|f| clean_field(&f, 80))
        .collect();

    let line =
        serde_json::to_string(&ev).map_err(|e| format!("Failed serializing journal event: {e}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(repo))
        .map_err(|e| format!("Failed opening journal.jsonl: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("Failed appending journal.jsonl: {e}"))?;
    let _ = file.flush();
    drop(file);
    compact_journal_if_needed(repo);
    Ok(())
}

/// Read all valid events from `<repo>/.checkpoints/journal.jsonl` (bounded to latest 2 MB).
pub fn read_journal(repo: &Path) -> Vec<JournalEvent> {
    let jp = journal_path(repo);
    let Ok(mut file) = File::open(&jp) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if meta.len() > MAX_JOURNAL_BYTES {
        let start = meta.len() - MAX_JOURNAL_BYTES;
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&buf);
    raw.lines()
        .filter_map(|ln| serde_json::from_str::<JournalEvent>(ln).ok())
        .collect()
}

/// Ingest new verification/runner lines appended to `.checkpoints/events.jsonl` using precomputed context.
pub fn ingest_events_jsonl_with_ctx(
    repo: &Path,
    git: &GitSummary,
    latest_ref: Option<&str>,
) -> Result<usize, String> {
    let ep = events_path(repo);
    if !ep.is_file() {
        return Ok(0);
    }
    let meta = fs::metadata(&ep).map_err(|e| format!("Failed stat {}: {e}", ep.display()))?;
    let mut cursor = load_cursor(repo);
    if meta.len() < cursor.events_offset {
        cursor.events_offset = 0;
    }
    if meta.len() == cursor.events_offset {
        return Ok(0);
    }

    let mut file = File::open(&ep).map_err(|e| format!("Failed opening {}: {e}", ep.display()))?;
    file.seek(SeekFrom::Start(cursor.events_offset))
        .map_err(|e| format!("Failed seeking {}: {e}", ep.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_INGEST_CHUNK_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", ep.display()))?;

    // Consume up to the last complete newline. If a single unterminated line fills the entire 2 MB cap, skip past it.
    let consumed = match buf.iter().rposition(|&b| b == b'\n') {
        Some(last_nl) => last_nl + 1,
        None => {
            if buf.len() as u64 >= MAX_INGEST_CHUNK_BYTES {
                cursor.events_offset += buf.len() as u64;
                save_cursor(repo, &cursor)?;
            }
            return Ok(0);
        }
    };
    let slice = String::from_utf8_lossy(&buf[..consumed]);
    let mut count = 0usize;

    for raw_line in slice.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(inc) = serde_json::from_str::<IncomingEvent>(trimmed) else {
            continue;
        };
        let status_up = inc.status.unwrap_or_default().to_ascii_uppercase();
        let exit_code = inc.exit_code.or(match status_up.as_str() {
            "PASS" | "OK" => Some(0),
            "FAIL" | "ERROR" => Some(1),
            _ => None,
        });
        let kind = match inc.kind.as_deref().unwrap_or("verify") {
            "verify" => {
                if exit_code == Some(0) {
                    "working".to_string()
                } else {
                    "failed".to_string()
                }
            }
            other => other.to_string(),
        };
        let summary = inc.summary.unwrap_or_else(|| {
            if exit_code == Some(0) {
                "verify.py passed".to_string()
            } else if !inc.failed_checks.is_empty() {
                format!("verify.py failed: {}", inc.failed_checks.join(", "))
            } else {
                format!("verify.py failed (exit {})", exit_code.unwrap_or(1))
            }
        });
        append_event(
            repo,
            JournalEvent {
                ts: inc.ts.unwrap_or_else(|| Utc::now().to_rfc3339()),
                kind,
                actor: inc.actor.unwrap_or_else(|| "verify.py".to_string()),
                branch: git.branch.clone(),
                head: git.head_short.clone(),
                dirty_count: git.dirty_files.len(),
                snapshot_ref: latest_ref.map(String::from),
                summary,
                command: inc.command,
                exit_code,
                failed_checks: inc.failed_checks,
                next_action: inc.next_action,
            },
        )?;
        count += 1;
    }

    cursor.events_offset += consumed as u64;
    save_cursor(repo, &cursor)?;
    Ok(count)
}

/// Ingest new verification/runner lines appended to `.checkpoints/events.jsonl`.
pub fn ingest_events_jsonl(repo: &Path) -> Result<usize, String> {
    let git = git_status_summary(repo);
    let latest_ref = list_checkpoint_refs(repo).into_iter().next();
    ingest_events_jsonl_with_ctx(repo, &git, latest_ref.as_deref())
}

fn find_last_working_ref_in(events: &[JournalEvent]) -> Option<String> {
    events
        .iter()
        .rev()
        .find(|e| {
            (e.kind == "working" || (e.kind == "verify" && e.exit_code == Some(0)))
                && e.snapshot_ref.is_some()
        })
        .and_then(|e| e.snapshot_ref.clone())
}

/// Find the most recent verified-working snapshot ref recorded in the journal.
pub fn find_last_working_ref(repo: &Path) -> Option<String> {
    let events = read_journal(repo);
    find_last_working_ref_in(&events)
}

/// Render and atomically write `<repo>/.checkpoints/STATE.md` using precomputed Git summary and refs.
pub fn refresh_state_md_with_ctx(
    repo: &Path,
    git: &GitSummary,
    refs: &[String],
) -> Result<String, String> {
    ensure_checkpoints_dir(repo)?;
    let events = read_journal(repo);
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");

    let last_working = events
        .iter()
        .rev()
        .find(|e| e.kind == "working" || (e.kind == "verify" && e.exit_code == Some(0)));

    let recent_failures: Vec<&JournalEvent> = events
        .iter()
        .rev()
        .filter(|e| e.kind == "failed" || (e.exit_code.is_some() && e.exit_code != Some(0)))
        .take(5)
        .collect();

    let recent_decisions: Vec<&JournalEvent> = events
        .iter()
        .rev()
        .filter(|e| matches!(e.kind.as_str(), "decision" | "handoff" | "attempt"))
        .take(5)
        .collect();

    let next_action = events
        .iter()
        .rev()
        .find_map(|e| e.next_action.as_deref())
        .unwrap_or("Inspect latest checks and continue next ready item.");

    let repo_name = repo
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "project".to_string());

    let mut md = String::new();
    md.push_str(&format!("# Checkpoint State: {repo_name}\n\n"));
    md.push_str(&format!("- **Updated:** `{now}`\n"));
    if git.is_git {
        md.push_str(&format!(
            "- **Git:** branch `{}` | HEAD `{}` ({}) | dirty files: `{}` | shadow refs: `{}`\n",
            git.branch,
            git.head_short,
            if git.head_subject.is_empty() {
                "no commits"
            } else {
                &git.head_subject
            },
            git.dirty_files.len(),
            refs.len()
        ));
    } else {
        md.push_str("- **Git:** not a git repository (journal-only mode)\n");
    }
    md.push_str(&format!("- **Next Action:** {next_action}\n"));

    md.push_str("\n## Last Verified Working\n");
    if let Some(w) = last_working {
        let ref_txt = w
            .snapshot_ref
            .as_deref()
            .map(|r| format!(" | ref `{r}`"))
            .unwrap_or_default();
        md.push_str(&format!(
            "- `{}` ({}, HEAD `{}`{}): {}\n",
            w.ts, w.actor, w.head, ref_txt, w.summary
        ));
    } else if let Some(latest_ref) = refs.first() {
        md.push_str(&format!(
            "- No verified `working` run recorded yet. Latest shadow snapshot: `{latest_ref}`.\n"
        ));
    } else {
        md.push_str(
            "- None recorded yet. Run `scripts/verify.py` or `chk record --kind working`.\n",
        );
    }

    md.push_str("\n## Tried & Failed (Do Not Repeat)\n");
    if recent_failures.is_empty() {
        md.push_str("- None recorded.\n");
    } else {
        for f in recent_failures {
            let exit_txt = f
                .exit_code
                .map(|c| format!(" [exit {c}]"))
                .unwrap_or_default();
            md.push_str(&format!(
                "- `{}` ({}){exit_txt}: {}\n",
                f.ts, f.actor, f.summary
            ));
        }
    }

    if !recent_decisions.is_empty() {
        md.push_str("\n## Recent Attempts & Decisions\n");
        for d in recent_decisions {
            md.push_str(&format!(
                "- `{}` [{}] ({}): {}\n",
                d.ts, d.kind, d.actor, d.summary
            ));
        }
    }

    if !git.dirty_files.is_empty() {
        md.push_str("\n## Uncommitted Files\n");
        for line in git.dirty_files.iter().take(12) {
            md.push_str(&format!("- `{}`\n", redact_secrets(line)));
        }
        if git.dirty_files.len() > 12 {
            md.push_str(&format!("- ... (+{} more)\n", git.dirty_files.len() - 12));
        }
    }

    md.push_str("\n## Recent Timeline\n");
    if events.is_empty() {
        md.push_str("- No checkpoint events yet.\n");
    } else {
        for e in events.iter().rev().take(8) {
            let ref_part = e
                .snapshot_ref
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            md.push_str(&format!(
                "- `{}` [{}] {}: {}{}\n",
                e.ts, e.kind, e.actor, e.summary, ref_part
            ));
        }
    }

    if let Some(w_ref) = find_last_working_ref_in(&events).or_else(|| refs.first().cloned()) {
        md.push_str(&format!(
            "\n## Recovery\n- Diff: `chk rollback --ref {w_ref}` | Restore: `chk rollback --ref {w_ref} --apply`\n"
        ));
    }

    if md.len() > MAX_STATE_BYTES {
        let mut cut = MAX_STATE_BYTES.saturating_sub(32);
        while cut > 0 && !md.is_char_boundary(cut) {
            cut -= 1;
        }
        md.truncate(cut);
        md.push_str("\n... (truncated to budget)\n");
    }

    atomic_write(&state_md_path(repo), &md)?;
    Ok(md)
}

/// Render and atomically write `<repo>/.checkpoints/STATE.md` capped under `MAX_STATE_BYTES`.
pub fn refresh_state_md(repo: &Path) -> Result<String, String> {
    let git = git_status_summary(repo);
    let refs = list_checkpoint_refs(repo);
    refresh_state_md_with_ctx(repo, &git, &refs)
}

/// Check if `.gitignore` ignores `.checkpoints/` and return true if covered.
pub fn gitignore_covers_checkpoints(repo: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(repo.join(".gitignore")) else {
        return false;
    };
    raw.lines().any(|ln| {
        matches!(
            ln.trim(),
            ".checkpoints" | ".checkpoints/" | "/.checkpoints" | "/.checkpoints/"
        )
    })
}
