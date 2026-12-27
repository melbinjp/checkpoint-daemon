//! Isolated-index shadow Git snapshots (`refs/checkpoints/*`) with zero
//! contention on `.git/index` and zero pollution of `git log` or branches.

use crate::redact::{is_ignored_or_sensitive_rel, redact_secrets};
use chrono::Utc;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_SNAPSHOT_BYTES: u64 = 10 * 1024 * 1024;

static REF_SEQ: AtomicU64 = AtomicU64::new(0);
static IDX_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, Default)]
pub struct GitSummary {
    pub is_git: bool,
    pub branch: String,
    pub head_short: String,
    pub head_subject: String,
    pub dirty_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum SnapshotOutcome {
    Created {
        ref_name: String,
        commit_oid: String,
        tree_oid: String,
        file_count: usize,
    },
    Unchanged {
        tree_oid: String,
    },
    NotGitRepo,
}

fn git_cmd(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn run_git(repo: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Output, String> {
    let mut cmd = git_cmd(repo);
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
        .map_err(|e| format!("Failed executing git {:?}: {e}", args))
}

fn resolve_git_path(repo: &Path, flag: &str) -> Option<PathBuf> {
    let out = run_git(repo, &["rev-parse", flag], &[]).ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(&raw);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(repo.join(p))
    }
}

fn resolve_git_dir(repo: &Path) -> Option<PathBuf> {
    resolve_git_path(repo, "--git-dir")
}

/// Ensure `.checkpoints/` is ignored locally via `<git-dir>/info/exclude` when not already in `.gitignore`.
/// Never modifies tracked `.gitignore`, keeping `git status` completely clean on any repo.
pub fn ensure_local_git_exclude(repo: &Path) -> Result<bool, String> {
    if crate::store::gitignore_covers_checkpoints(repo) {
        return Ok(false);
    }
    let out = match run_git(repo, &["rev-parse", "--git-path", "info/exclude"], &[]) {
        Ok(o) if o.status.success() => o,
        _ => return Ok(false),
    };
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Ok(false);
    }
    let p = PathBuf::from(&raw);
    let exclude_path = if p.is_absolute() { p } else { repo.join(p) };
    let existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    if existing.lines().any(|ln| {
        matches!(
            ln.trim(),
            ".checkpoints" | ".checkpoints/" | "/.checkpoints" | "/.checkpoints/"
        )
    }) {
        return Ok(false);
    }
    if let Some(parent) = exclude_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated
        .push_str("# Local checkpoint-daemon state (untracked, zero repo diff)\n.checkpoints/\n");
    crate::registry::atomic_write(&exclude_path, &updated)?;
    Ok(true)
}

/// Scope shadow refs per linked git worktree so sibling worktrees never collide or prune each other.
pub fn checkpoint_ref_prefix(repo: &Path) -> String {
    let Some(git_dir) = resolve_git_dir(repo) else {
        return "refs/checkpoints".to_string();
    };
    let Some(common_dir) = resolve_git_path(repo, "--git-common-dir") else {
        return "refs/checkpoints".to_string();
    };
    let gd_canon = fs::canonicalize(&git_dir).unwrap_or(git_dir);
    let cd_canon = fs::canonicalize(&common_dir).unwrap_or(common_dir);
    if gd_canon == cd_canon {
        return "refs/checkpoints".to_string();
    }
    let raw_name = gd_canon
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "worktree".to_string());
    let slug: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let slug = if slug.is_empty() {
        "worktree".to_string()
    } else {
        slug
    };
    format!("refs/checkpoints/wt-{slug}")
}

/// Inspect current branch, HEAD commit, and dirty working-tree files (read-only).
pub fn git_status_summary(repo: &Path) -> GitSummary {
    if resolve_git_dir(repo).is_none() {
        return GitSummary::default();
    }
    let branch = run_git(repo, &["branch", "--show-current"], &[])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "DETACHED".to_string());

    let head_short = run_git(repo, &["rev-parse", "--short", "HEAD"], &[])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unborn".to_string());

    let head_subject = run_git(repo, &["log", "-1", "--pretty=%s"], &[])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| redact_secrets(String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or_default();

    // Use `-z` so special characters, spaces, non-ASCII, and renames parse unambiguously.
    let dirty_files = run_git(repo, &["status", "--porcelain=v1", "-uall", "-z"], &[])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_porcelain_z(&o.stdout))
        .unwrap_or_default();

    GitSummary {
        is_git: true,
        branch,
        head_short,
        head_subject,
        dirty_files,
    }
}

fn parse_porcelain_z(raw: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut parts = raw.split(|&b| b == 0).peekable();
    while let Some(rec) = parts.next() {
        if rec.len() < 4 {
            continue;
        }
        let status = String::from_utf8_lossy(&rec[..2]).to_string();
        let path1 = String::from_utf8_lossy(&rec[3..]).to_string();
        let is_rename_or_copy = status.starts_with('R')
            || status.starts_with('C')
            || status.ends_with('R')
            || status.ends_with('C');
        let path2 = if is_rename_or_copy {
            parts.next().map(|b| String::from_utf8_lossy(b).to_string())
        } else {
            None
        };

        if is_ignored_or_sensitive_rel(Path::new(&path1)) {
            continue;
        }
        if let Some(ref orig) = path2 {
            if is_ignored_or_sensitive_rel(Path::new(orig)) {
                continue;
            }
            out.push(format!("{status} {orig} -> {path1}"));
        } else {
            out.push(format!("{status} {path1}"));
        }
        if out.len() >= 40 {
            break;
        }
    }
    out
}

/// List checkpoint refs for this repo/worktree sorted newest-first deterministically by refname.
pub fn list_checkpoint_refs(repo: &Path) -> Vec<String> {
    let prefix = checkpoint_ref_prefix(repo);
    let Ok(out) = run_git(
        repo,
        &[
            "for-each-ref",
            "--sort=-refname",
            "--format=%(refname)",
            &prefix,
        ],
        &[],
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let prefix_slash = format!("{prefix}/");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| {
            // For the main repo (`refs/checkpoints`), ignore nested `wt-*` worktree namespaces.
            if let Some(rest) = s.strip_prefix(&prefix_slash) {
                if prefix == "refs/checkpoints" {
                    !rest.contains('/')
                } else {
                    true
                }
            } else {
                false
            }
        })
        .map(String::from)
        .collect()
}

fn latest_checkpoint_tree(repo: &Path) -> Option<String> {
    let newest = list_checkpoint_refs(repo).into_iter().next()?;
    let out = run_git(repo, &["rev-parse", &format!("{newest}^{{tree}}")], &[]).ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_safe_regular_file(repo_canon: &Path, rel: &Path) -> bool {
    if is_ignored_or_sensitive_rel(rel) {
        return false;
    }

    // Walk every ancestor component inside the repo to block symlinks and Windows junctions.
    let mut cur = repo_canon.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if is_reparse_or_symlink(&meta) {
            return false;
        }
    }

    let Ok(meta) = fs::symlink_metadata(&cur) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_SNAPSHOT_BYTES {
        return false;
    }

    let Ok(resolved) = fs::canonicalize(&cur) else {
        return false;
    };
    let Ok(resolved_rel) = resolved.strip_prefix(repo_canon) else {
        return false;
    };
    if is_ignored_or_sensitive_rel(resolved_rel) {
        return false;
    }

    // Skip locked/unreadable files (e.g., active IDE/DB locks on Windows) rather than failing the whole snapshot.
    File::open(&cur).is_ok()
}

fn temp_index_path(git_dir: &Path, tag: &str) -> PathBuf {
    let seq = IDX_SEQ.fetch_add(1, Ordering::Relaxed);
    git_dir.join(format!(
        "checkpoint-daemon.{tag}.{}.{seq}.index",
        std::process::id()
    ))
}

fn allocate_unique_ref_name(repo: &Path, prefix: &str, short_oid: &str) -> String {
    for _ in 0..32 {
        let seq = REF_SEQ.fetch_add(1, Ordering::Relaxed) % 1000;
        let ts = Utc::now().format("%Y%m%dT%H%M%S%3fZ");
        let candidate = format!("{prefix}/{ts}-{seq:03}-{short_oid}");
        let exists = run_git(repo, &["show-ref", "--verify", "--quiet", &candidate], &[])
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !exists {
            return candidate;
        }
    }
    let ts = Utc::now().format("%Y%m%dT%H%M%S%6fZ");
    format!("{prefix}/{ts}-{short_oid}")
}

fn create_shadow_snapshot_inner(
    repo: &Path,
    reason: &str,
    max_refs: usize,
    force_new: bool,
    protected_ref: Option<&str>,
) -> Result<SnapshotOutcome, String> {
    let Some(git_dir) = resolve_git_dir(repo) else {
        return Ok(SnapshotOutcome::NotGitRepo);
    };
    let repo_canon = fs::canonicalize(repo)
        .map_err(|e| format!("Failed resolving repo {}: {e}", repo.display()))?;

    // Enumerate tracked + untracked non-ignored paths as raw NUL-delimited bytes.
    let ls = run_git(
        repo,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
        &[],
    )?;
    if !ls.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&ls.stderr).trim()
        ));
    }

    let mut safe_paths: Vec<Vec<u8>> = Vec::new();
    for raw in ls.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel_path: PathBuf = {
            #[cfg(unix)]
            {
                use std::ffi::OsStr;
                use std::os::unix::ffi::OsStrExt;
                PathBuf::from(OsStr::from_bytes(raw))
            }
            #[cfg(not(unix))]
            {
                let Ok(s) = std::str::from_utf8(raw) else {
                    continue;
                };
                PathBuf::from(s)
            }
        };
        if is_safe_regular_file(&repo_canon, &rel_path) {
            safe_paths.push(raw.to_vec());
        }
    }
    safe_paths.sort();
    safe_paths.dedup();

    // Isolated index path so we NEVER touch `.git/index` or `.git/index.lock`.
    let temp_index = temp_index_path(&git_dir, "snap");
    let temp_index_lock = PathBuf::from(format!("{}.lock", temp_index.display()));
    let _ = fs::remove_file(&temp_index);
    let _ = fs::remove_file(&temp_index_lock);
    let index_str = temp_index.to_string_lossy().to_string();

    let result = (|| -> Result<SnapshotOutcome, String> {
        let env_idx = [("GIT_INDEX_FILE", index_str.as_str())];
        let empty = run_git(repo, &["read-tree", "--empty"], &env_idx)?;
        if !empty.status.success() {
            return Err(format!(
                "git read-tree --empty failed: {}",
                String::from_utf8_lossy(&empty.stderr).trim()
            ));
        }

        if !safe_paths.is_empty() {
            let mut cmd = git_cmd(repo);
            cmd.args(["update-index", "--add", "--replace", "-z", "--stdin"])
                .env("GIT_INDEX_FILE", &index_str)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("Failed spawning git update-index: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                for p in &safe_paths {
                    stdin
                        .write_all(p)
                        .and_then(|_| stdin.write_all(&[0]))
                        .map_err(|e| format!("Failed piping paths to git update-index: {e}"))?;
                }
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("git update-index wait failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "git update-index failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }

        let wt = run_git(repo, &["write-tree"], &env_idx)?;
        if !wt.status.success() {
            return Err(format!(
                "git write-tree failed: {}",
                String::from_utf8_lossy(&wt.stderr).trim()
            ));
        }
        let tree_oid = String::from_utf8_lossy(&wt.stdout).trim().to_string();

        if !force_new {
            if let Some(prev_tree) = latest_checkpoint_tree(repo) {
                if prev_tree == tree_oid {
                    return Ok(SnapshotOutcome::Unchanged { tree_oid });
                }
            }
        }

        let head_oid = run_git(repo, &["rev-parse", "--verify", "HEAD"], &[])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

        let msg = redact_secrets(reason);
        let mut ct_args: Vec<&str> = vec!["commit-tree", &tree_oid];
        if let Some(ref parent) = head_oid {
            ct_args.push("-p");
            ct_args.push(parent);
        }
        ct_args.push("-m");
        ct_args.push(&msg);

        let ct_env = [
            ("GIT_AUTHOR_NAME", "checkpoint-daemon"),
            ("GIT_AUTHOR_EMAIL", "checkpoint@local"),
            ("GIT_COMMITTER_NAME", "checkpoint-daemon"),
            ("GIT_COMMITTER_EMAIL", "checkpoint@local"),
        ];
        let ct = run_git(repo, &ct_args, &ct_env)?;
        if !ct.status.success() {
            return Err(format!(
                "git commit-tree failed: {}",
                String::from_utf8_lossy(&ct.stderr).trim()
            ));
        }
        let commit_oid = String::from_utf8_lossy(&ct.stdout).trim().to_string();
        let short = &commit_oid[..commit_oid.len().min(8)];
        let prefix = checkpoint_ref_prefix(repo);
        let ref_name = allocate_unique_ref_name(repo, &prefix, short);

        let upd = run_git(repo, &["update-ref", &ref_name, &commit_oid], &[])?;
        if !upd.status.success() {
            return Err(format!(
                "git update-ref failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            ));
        }

        prune_checkpoint_refs_protecting(repo, max_refs.max(5), protected_ref);

        Ok(SnapshotOutcome::Created {
            ref_name,
            commit_oid,
            tree_oid,
            file_count: safe_paths.len(),
        })
    })();

    let _ = fs::remove_file(&temp_index);
    let _ = fs::remove_file(&temp_index_lock);
    result
}

/// Create a deduplicated shadow Git snapshot using an isolated index file.
pub fn create_shadow_snapshot(
    repo: &Path,
    reason: &str,
    max_refs: usize,
    force_new: bool,
) -> Result<SnapshotOutcome, String> {
    create_shadow_snapshot_inner(repo, reason, max_refs, force_new, None)
}

pub fn prune_checkpoint_refs(repo: &Path, max_refs: usize) {
    prune_checkpoint_refs_protecting(repo, max_refs, None);
}

fn prune_checkpoint_refs_protecting(repo: &Path, max_refs: usize, protected_ref: Option<&str>) {
    let refs = list_checkpoint_refs(repo);
    if refs.len() <= max_refs {
        return;
    }
    for old in &refs[max_refs..] {
        if protected_ref.is_some_and(|p| p == old) {
            continue;
        }
        let _ = run_git(repo, &["update-ref", "-d", old], &[]);
    }
}

/// Validate a checkpoint ref strictly to prevent option injection or arbitrary refs.
pub fn validate_checkpoint_ref(ref_name: &str) -> Result<String, String> {
    let cleaned = ref_name.trim();
    if !cleaned.starts_with("refs/checkpoints/")
        || cleaned.contains("..")
        || cleaned
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')))
    {
        return Err(format!("Invalid checkpoint ref: {ref_name}"));
    }
    Ok(cleaned.to_string())
}

fn find_unbacked_oversized_overwrite(repo: &Path, valid_ref: &str) -> Option<String> {
    let out = run_git(
        repo,
        &["ls-tree", "-r", "--name-only", "-z", valid_ref],
        &[],
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(rel) = std::str::from_utf8(raw) else {
            continue;
        };
        let full = repo.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.is_file() && meta.len() > MAX_SNAPSHOT_BYTES {
                return Some(format!("{rel} ({} bytes)", meta.len()));
            }
        }
    }
    None
}

/// Show a read-only diff summary against a checkpoint ref, or restore files safely with `--apply`.
/// Never modifies the user's real `.git/index` staging area.
pub fn rollback_to_ref(
    repo: &Path,
    ref_name: &str,
    apply: bool,
    max_refs: usize,
) -> Result<String, String> {
    rollback_to_ref_with_force(repo, ref_name, apply, max_refs, false)
}

/// Same as `rollback_to_ref`, with an explicit `force` toggle for overwriting `> 10 MB` files.
pub fn rollback_to_ref_with_force(
    repo: &Path,
    ref_name: &str,
    apply: bool,
    max_refs: usize,
    force: bool,
) -> Result<String, String> {
    let valid_ref = validate_checkpoint_ref(ref_name)?;
    let verify = run_git(repo, &["rev-parse", "--verify", &valid_ref], &[])?;
    if !verify.status.success() {
        return Err(format!("Checkpoint ref not found: {valid_ref}"));
    }

    if !apply {
        let diff = run_git(repo, &["diff", "--stat", &valid_ref], &[])?;
        let text = String::from_utf8_lossy(&diff.stdout).trim().to_string();
        return Ok(if text.is_empty() {
            format!("Working tree matches {valid_ref} (no diff).")
        } else {
            format!("Dry-run diff against {valid_ref}:\n{text}\n\nPass --apply to restore.")
        });
    }

    if !force {
        if let Some(big) = find_unbacked_oversized_overwrite(repo, &valid_ref) {
            return Err(format!(
                "Aborted rollback: working file {big} exceeds the 10 MB safety-backup limit and would be overwritten. Back it up or pass --force."
            ));
        }
    }

    let git_dir =
        resolve_git_dir(repo).ok_or_else(|| format!("Not a git repository: {}", repo.display()))?;

    // Safety net: capture current state BEFORE overwriting, protecting `valid_ref` from pruning.
    let backup = create_shadow_snapshot_inner(
        repo,
        "pre-rollback safety snapshot",
        max_refs.max(5) + 1,
        true,
        Some(&valid_ref),
    )?;
    let backup_note = match backup {
        SnapshotOutcome::Created { ref_name, .. } => format!("Safety backup saved at {ref_name}."),
        _ => "Safety backup skipped.".to_string(),
    };

    // Materialize `valid_ref` into the working tree via an ISOLATED index so `.git/index` is untouched.
    let temp_index = temp_index_path(&git_dir, "rollback");
    let temp_index_lock = PathBuf::from(format!("{}.lock", temp_index.display()));
    let _ = fs::remove_file(&temp_index);
    let _ = fs::remove_file(&temp_index_lock);
    let index_str = temp_index.to_string_lossy().to_string();

    let restore_res = (|| -> Result<(), String> {
        let env_idx = [("GIT_INDEX_FILE", index_str.as_str())];
        let rt = run_git(repo, &["read-tree", &valid_ref], &env_idx)?;
        if !rt.status.success() {
            return Err(format!(
                "Rollback read-tree failed: {}",
                String::from_utf8_lossy(&rt.stderr).trim()
            ));
        }
        let co = run_git(repo, &["checkout-index", "--all", "--force"], &env_idx)?;
        if !co.status.success() {
            return Err(format!(
                "Rollback checkout-index failed: {}",
                String::from_utf8_lossy(&co.stderr).trim()
            ));
        }
        Ok(())
    })();

    let _ = fs::remove_file(&temp_index);
    let _ = fs::remove_file(&temp_index_lock);
    restore_res?;

    prune_checkpoint_refs(repo, max_refs.max(5));

    Ok(format!(
        "Restored working tree files from {valid_ref}. {backup_note}"
    ))
}
