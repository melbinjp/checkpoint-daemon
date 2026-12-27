//! Optional, strictly isolated passive session-log tailer (zero provider hooks).
//! Tails local Claude Code and Codex JSONL logs read-only by durable byte offset,
//! matching strictly on the watched repository path and skipping private or nested repos.

use crate::git_shadow::{git_status_summary, list_checkpoint_refs, GitSummary};
use crate::redact::has_private_marker;
use crate::store::{append_event, load_cursor, save_cursor, JournalEvent};
use chrono::Utc;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MAX_TAIL_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_MAX_LOG_AGE: Duration = Duration::from_secs(24 * 3600);

fn norm_path(p: &str) -> String {
    p.trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(p.trim())
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// Verify `cwd` is inside `repo` AND does not cross into a nested `.private-project` or separate `.git` repo.
fn cwd_belongs_safely_to_repo(cwd: &str, repo: &Path, repo_norm: &str) -> bool {
    let cnorm = norm_path(cwd);
    if cnorm == repo_norm {
        return true;
    }
    let Some(suffix) = cnorm.strip_prefix(&format!("{repo_norm}/")) else {
        return false;
    };
    let mut cur = repo.to_path_buf();
    for seg in suffix.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        if has_private_marker(&cur) || cur.join(".git").exists() {
            return false;
        }
    }
    true
}

fn encode_claude_project_name(repo: &Path) -> String {
    // Claude Code encodes `C:\Workspace\app` as `C--Workspace-app`.
    let raw = repo.to_string_lossy().replace('\\', "/");
    let replaced = raw.replace(":/", "--").replace(['/', ':'], "-");
    replaced.trim_end_matches('-').to_string()
}

fn home_dir() -> Option<PathBuf> {
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
}

fn is_within_age(p: &Path, max_age: Option<Duration>) -> bool {
    let Some(limit) = max_age else {
        return true;
    };
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    SystemTime::now()
        .duration_since(mtime)
        .unwrap_or(Duration::ZERO)
        <= limit
}

fn claude_project_files(repo: &Path, base_override: Option<&Path>) -> Vec<PathBuf> {
    let (root, max_age) = match base_override {
        Some(b) => (b.to_path_buf(), None),
        None => match home_dir() {
            Some(h) => (
                h.join(".claude").join("projects"),
                Some(DEFAULT_MAX_LOG_AGE),
            ),
            None => return Vec::new(),
        },
    };
    if !root.is_dir() {
        return Vec::new();
    }
    let want = encode_claude_project_name(repo).to_ascii_lowercase();
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name != want {
            continue;
        }
        if let Ok(files) = fs::read_dir(&p) {
            for f in files.flatten() {
                let fp = f.path();
                if fp.is_file()
                    && fp.extension().and_then(|e| e.to_str()) == Some("jsonl")
                    && is_within_age(&fp, max_age)
                {
                    out.push(fp);
                }
            }
        }
    }
    out.sort();
    out
}

fn walk_codex_rollouts(
    dir: &Path,
    depth: usize,
    max_age: Option<Duration>,
    out: &mut Vec<PathBuf>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_codex_rollouts(&p, depth + 1, max_age, out);
        } else if p.is_file() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("rollout-")
                && name.ends_with(".jsonl")
                && is_within_age(&p, max_age)
            {
                out.push(p);
            }
        }
    }
}

fn codex_file_matches_repo(fp: &Path, repo: &Path, repo_norm: &str) -> bool {
    let Ok(f) = File::open(fp) else {
        return false;
    };
    let reader = BufReader::new(f);
    for line in reader.lines().take(32).flatten() {
        let Ok(val) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) == Some("session_meta") {
            if let Some(cwd) = val
                .get("payload")
                .and_then(|p| p.get("cwd"))
                .and_then(Value::as_str)
            {
                return cwd_belongs_safely_to_repo(cwd, repo, repo_norm);
            }
        }
    }
    false
}

fn codex_session_files(repo: &Path, base_override: Option<&Path>) -> Vec<PathBuf> {
    let (root, max_age) = match base_override {
        Some(b) => (b.to_path_buf(), None),
        None => match home_dir() {
            Some(h) => (h.join(".codex").join("sessions"), Some(DEFAULT_MAX_LOG_AGE)),
            None => return Vec::new(),
        },
    };
    if !root.is_dir() {
        return Vec::new();
    }
    let repo_norm = norm_path(&repo.to_string_lossy());
    let mut candidates = Vec::new();
    walk_codex_rollouts(&root, 0, max_age, &mut candidates);
    candidates.sort();
    candidates
        .into_iter()
        .filter(|fp| codex_file_matches_repo(fp, repo, &repo_norm))
        .collect()
}

fn extract_claude_signal(entry: &Value) -> Option<(String, String, Option<String>)> {
    let etype = entry.get("type").and_then(Value::as_str)?;
    if etype == "assistant" {
        let blocks = entry
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)?;
        for b in blocks {
            if b.get("type").and_then(Value::as_str) == Some("tool_use") {
                let name = b.get("name").and_then(Value::as_str).unwrap_or("tool");
                if matches!(name, "Bash" | "Write" | "Edit") {
                    let cmd = b
                        .get("input")
                        .and_then(|i| i.get("command").or_else(|| i.get("file_path")))
                        .and_then(Value::as_str)
                        .map(String::from);
                    return Some(("attempt".to_string(), format!("Claude {name} invoked"), cmd));
                }
            }
        }
    } else if etype == "user" {
        let blocks = entry
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)?;
        for b in blocks {
            if b.get("type").and_then(Value::as_str) == Some("tool_result")
                && b.get("is_error").and_then(Value::as_bool) == Some(true)
            {
                let msg = b
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("tool command returned error");
                return Some(("failed".to_string(), format!("Tool error: {msg}"), None));
            }
        }
    }
    None
}

fn extract_codex_signal(entry: &Value) -> Option<(String, String, Option<String>)> {
    let etype = entry.get("type").and_then(Value::as_str)?;
    let payload = entry.get("payload")?;
    let ptype = payload.get("type").and_then(Value::as_str)?;

    if etype == "event_msg" && ptype == "task_complete" {
        if let Some(err) = payload.get("error").and_then(Value::as_str) {
            if !err.trim().is_empty() {
                return Some((
                    "failed".to_string(),
                    format!("Codex task error: {err}"),
                    None,
                ));
            }
        }
        if let Some(msg) = payload.get("last_agent_message").and_then(Value::as_str) {
            if !msg.trim().is_empty() {
                return Some((
                    "decision".to_string(),
                    format!("Codex task complete: {msg}"),
                    None,
                ));
            }
        }
    } else if etype == "response_item" && matches!(ptype, "function_call" | "custom_tool_call") {
        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let arg_preview = payload
            .get("arguments")
            .or_else(|| payload.get("input"))
            .and_then(Value::as_str)
            .map(String::from);
        return Some((
            "attempt".to_string(),
            format!("Codex {name} invoked"),
            arg_preview,
        ));
    }
    None
}

fn tail_file_lines(fp: &Path, offset: &mut u64) -> Option<String> {
    let meta = fs::metadata(fp).ok()?;
    if meta.len() < *offset {
        *offset = 0;
    }
    if meta.len() == *offset {
        return None;
    }
    let mut f = File::open(fp).ok()?;
    f.seek(SeekFrom::Start(*offset)).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_TAIL_CHUNK_BYTES).read_to_end(&mut buf).ok()?;
    match buf.iter().rposition(|&b| b == b'\n') {
        Some(last_nl) => {
            let consumed = last_nl + 1;
            *offset += consumed as u64;
            Some(String::from_utf8_lossy(&buf[..consumed]).into_owned())
        }
        None => {
            // Skip oversized unterminated line cleanly instead of re-reading 2 MB every tick.
            if buf.len() as u64 >= MAX_TAIL_CHUNK_BYTES {
                *offset += buf.len() as u64;
            }
            None
        }
    }
}

/// Tail passive Claude Code and Codex transcripts using precomputed Git summary and latest ref.
pub fn ingest_passive_transcripts_with_ctx(
    repo: &Path,
    allow_transcripts: bool,
    claude_projects_root: Option<&Path>,
    codex_sessions_root: Option<&Path>,
    git: &GitSummary,
    latest_ref: Option<&str>,
) -> Result<usize, String> {
    if !allow_transcripts || has_private_marker(repo) {
        return Ok(0);
    }

    let claude_files = claude_project_files(repo, claude_projects_root);
    let codex_files = codex_session_files(repo, codex_sessions_root);
    if claude_files.is_empty() && codex_files.is_empty() {
        return Ok(0);
    }

    let mut cursor = load_cursor(repo);
    let repo_norm = norm_path(&repo.to_string_lossy());
    let mut ingested = 0usize;
    let mut cursor_dirty = false;

    for fp in claude_files {
        let key = fp.to_string_lossy().to_string();
        let mut offset = *cursor.transcript_offsets.get(&key).unwrap_or(&0);
        let prev_offset = offset;
        let Some(text) = tail_file_lines(&fp, &mut offset) else {
            if offset != prev_offset {
                cursor.transcript_offsets.insert(key, offset);
                cursor_dirty = true;
            }
            continue;
        };
        cursor_dirty = true;
        let mut last_verified_cwd = false;
        for ln in text.lines() {
            let Ok(val) = serde_json::from_str::<Value>(ln) else {
                continue;
            };
            if let Some(cwd) = val.get("cwd").and_then(Value::as_str) {
                last_verified_cwd = cwd_belongs_safely_to_repo(cwd, repo, &repo_norm);
            }
            if !last_verified_cwd {
                continue;
            }
            if let Some((kind, summary, cmd)) = extract_claude_signal(&val) {
                let exit_code = if kind == "failed" { Some(1) } else { None };
                append_event(
                    repo,
                    JournalEvent {
                        ts: val
                            .get("timestamp")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| Utc::now().to_rfc3339()),
                        kind,
                        actor: "claude-passive".to_string(),
                        branch: git.branch.clone(),
                        head: git.head_short.clone(),
                        dirty_count: git.dirty_files.len(),
                        snapshot_ref: latest_ref.map(String::from),
                        summary,
                        command: cmd,
                        exit_code,
                        failed_checks: Vec::new(),
                        next_action: None,
                    },
                )?;
                ingested += 1;
            }
        }
        cursor.transcript_offsets.insert(key, offset);
    }

    for fp in codex_files {
        let key = fp.to_string_lossy().to_string();
        let mut offset = *cursor.transcript_offsets.get(&key).unwrap_or(&0);
        let prev_offset = offset;
        let Some(text) = tail_file_lines(&fp, &mut offset) else {
            if offset != prev_offset {
                cursor.transcript_offsets.insert(key, offset);
                cursor_dirty = true;
            }
            continue;
        };
        cursor_dirty = true;
        for ln in text.lines() {
            let Ok(val) = serde_json::from_str::<Value>(ln) else {
                continue;
            };
            if let Some((kind, summary, cmd)) = extract_codex_signal(&val) {
                let exit_code = if kind == "failed" { Some(1) } else { None };
                append_event(
                    repo,
                    JournalEvent {
                        ts: val
                            .get("timestamp")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| Utc::now().to_rfc3339()),
                        kind,
                        actor: "codex-passive".to_string(),
                        branch: git.branch.clone(),
                        head: git.head_short.clone(),
                        dirty_count: git.dirty_files.len(),
                        snapshot_ref: latest_ref.map(String::from),
                        summary,
                        command: cmd,
                        exit_code,
                        failed_checks: Vec::new(),
                        next_action: None,
                    },
                )?;
                ingested += 1;
            }
        }
        cursor.transcript_offsets.insert(key, offset);
    }

    if cursor_dirty {
        save_cursor(repo, &cursor)?;
    }
    Ok(ingested)
}

/// Tail passive Claude Code and Codex transcripts for one watched repo using durable
/// per-file byte offsets. Skips private repos and nested repositories automatically.
pub fn ingest_passive_transcripts(
    repo: &Path,
    allow_transcripts: bool,
    claude_projects_root: Option<&Path>,
    codex_sessions_root: Option<&Path>,
) -> Result<usize, String> {
    let git = git_status_summary(repo);
    let latest_ref = list_checkpoint_refs(repo).into_iter().next();
    ingest_passive_transcripts_with_ctx(
        repo,
        allow_transcripts,
        claude_projects_root,
        codex_sessions_root,
        &git,
        latest_ref.as_deref(),
    )
}
