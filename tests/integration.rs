//! End-to-end integration and security tests for checkpoint-daemon.

use checkpoint_daemon::git_shadow::{
    create_shadow_snapshot, list_checkpoint_refs, rollback_to_ref, validate_checkpoint_ref,
    SnapshotOutcome,
};
use checkpoint_daemon::store::{
    find_last_working_ref, ingest_events_jsonl, refresh_state_md, state_md_path, MAX_STATE_BYTES,
};
use checkpoint_daemon::transcript::ingest_passive_transcripts;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn init_git_repo(dir: &Path) {
    assert!(Command::new("git")
        .args(["init"])
        .current_dir(dir)
        .output()
        .expect("git init")
        .status
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Test User"])
        .current_dir(dir)
        .output()
        .expect("git config name")
        .status
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(dir)
        .output()
        .expect("git config email")
        .status
        .success());
    fs::write(dir.join(".gitignore"), ".checkpoints/\n").unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/app.py"), "def version():\n    return 1\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "-A"])
        .current_dir(dir)
        .output()
        .expect("git add")
        .status
        .success());
    assert!(Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(dir)
        .output()
        .expect("git commit")
        .status
        .success());
}

#[test]
fn shadow_snapshot_isolates_index_excludes_secrets_and_deduplicates() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_git_repo(repo);

    // Stage a legitimate file in the user's real Git index to prove we never touch it.
    fs::write(repo.join("staged.txt"), "user staged content\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "staged.txt"])
        .current_dir(repo)
        .output()
        .unwrap()
        .status
        .success());

    // Place unignored secret files AND a benign W3C DTCG design/tokens.json.
    fs::write(repo.join(".env"), "API_KEY=never_snapshot_me\n").unwrap();
    fs::create_dir_all(repo.join("secrets")).unwrap();
    fs::write(repo.join("secrets/prod.json"), "{\"k\":\"v\"}\n").unwrap();
    fs::create_dir_all(repo.join("design")).unwrap();
    fs::write(
        repo.join("design/tokens.json"),
        "{\"color\":{\"$value\":\"#112233\"}}\n",
    )
    .unwrap();

    let first = create_shadow_snapshot(repo, "first auto", 50, false).unwrap();
    let ref_name = match first {
        SnapshotOutcome::Created { ref_name, .. } => ref_name,
        other => panic!("expected Created, got {other:?}"),
    };

    // Inspect exact files stored in the shadow snapshot tree.
    let tree_ls = Command::new("git")
        .args(["ls-tree", "-r", "--name-only", &ref_name])
        .current_dir(repo)
        .output()
        .unwrap();
    let tree_files = String::from_utf8_lossy(&tree_ls.stdout);
    assert!(tree_files.contains("src/app.py"));
    assert!(tree_files.contains("design/tokens.json"));
    assert!(!tree_files.contains(".env"));
    assert!(!tree_files.contains("secrets/prod.json"));

    // Real user staging index must still contain staged.txt untouched.
    let cached = Command::new("git")
        .args(["diff", "--cached", "--name-only"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&cached.stdout).contains("staged.txt"));

    // Real git log must still contain only the initial commit.
    let log = Command::new("git")
        .args(["rev-list", "--count", "HEAD"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&log.stdout).trim(), "1");

    // Second snapshot with no changes must deduplicate.
    let second = create_shadow_snapshot(repo, "duplicate", 50, false).unwrap();
    assert!(matches!(second, SnapshotOutcome::Unchanged { .. }));
}

#[test]
fn events_ingestion_state_md_and_safe_rollback_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_git_repo(repo);

    // 1. Snapshot known-good v1 and record PASS verify receipt via events.jsonl.
    let snap = create_shadow_snapshot(repo, "known good v1", 50, false).unwrap();
    assert!(matches!(snap, SnapshotOutcome::Created { .. }));

    fs::create_dir_all(repo.join(".checkpoints")).unwrap();
    let fake_token = format!("{}{}", "sk_live_", "1234567890abcdefghij");
    fs::write(
        repo.join(".checkpoints/events.jsonl"),
        "{\"kind\":\"verify\",\"status\":\"PASS\",\"exit_code\":0,\"summary\":\"all 12 tests passed\"}\n",
    )
    .unwrap();
    assert_eq!(ingest_events_jsonl(repo).unwrap(), 1);
    let working_ref = find_last_working_ref(repo).expect("working ref recorded");

    // 2. Break src/app.py and record a FAIL verify event containing a secret pattern.
    fs::write(
        repo.join("src/app.py"),
        "def version():\n    return 999  # broken\n",
    )
    .unwrap();
    let mut ev = fs::read_to_string(repo.join(".checkpoints/events.jsonl")).unwrap();
    ev.push_str(&format!(
        "{{\"kind\":\"verify\",\"status\":\"FAIL\",\"exit_code\":1,\"failed_checks\":[\"pytest\"],\"summary\":\"failed auth with {fake_token}\"}}\n"
    ));
    fs::write(repo.join(".checkpoints/events.jsonl"), ev).unwrap();
    assert_eq!(ingest_events_jsonl(repo).unwrap(), 1);

    // 3. STATE.md must surface verified working + failed attempt, stay < budget, and redact secret.
    let md = refresh_state_md(repo).unwrap();
    assert!(md.len() <= MAX_STATE_BYTES);
    assert!(md.contains("all 12 tests passed"));
    assert!(md.contains("Tried & Failed"));
    assert!(md.contains("[REDACTED_SECRET]"));
    assert!(!md.contains(&fake_token));
    assert!(state_md_path(repo).is_file());

    // 4. Dry-run rollback must NOT alter broken src/app.py.
    let dry = rollback_to_ref(repo, &working_ref, false, 50).unwrap();
    assert!(dry.contains("Dry-run diff"));
    assert!(fs::read_to_string(repo.join("src/app.py"))
        .unwrap()
        .contains("999"));

    // 5. --apply rollback must save a safety backup ref and restore v1 cleanly.
    let refs_before = list_checkpoint_refs(repo).len();
    let applied = rollback_to_ref(repo, &working_ref, true, 50).unwrap();
    assert!(applied.contains("Safety backup saved"));
    assert!(fs::read_to_string(repo.join("src/app.py"))
        .unwrap()
        .contains("return 1"));
    assert!(list_checkpoint_refs(repo).len() > refs_before);
}

#[test]
fn rollback_ref_validation_blocks_option_injection_and_non_checkpoint_refs() {
    assert!(validate_checkpoint_ref("--delete").is_err());
    assert!(validate_checkpoint_ref("main").is_err());
    assert!(validate_checkpoint_ref("HEAD").is_err());
    assert!(validate_checkpoint_ref("refs/checkpoints/../heads/main").is_err());
    assert!(validate_checkpoint_ref("refs/checkpoints/20261223T120000Z-abc12345").is_ok());
}

#[test]
fn passive_transcript_tailer_isolates_repo_and_blocks_private_projects() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("my-app");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    let claude_root = tmp.path().join("claude_projects");
    let raw = repo.to_string_lossy().replace('\\', "/");
    let encoded = raw.replace(":/", "--").replace(['/', ':'], "-");
    let proj_dir = claude_root.join(encoded);
    fs::create_dir_all(&proj_dir).unwrap();

    let codex_root = tmp.path().join("codex_sessions");
    let codex_day = codex_root.join("2026").join("12").join("23");
    fs::create_dir_all(&codex_day).unwrap();
    let cwd_json = serde_json::to_string(&repo.to_string_lossy().to_string()).unwrap();
    let other_json = serde_json::to_string("C:\\unrelated\\other-repo").unwrap();

    // Matching Codex session for `repo`
    fs::write(
        codex_day.join("rollout-match.jsonl"),
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":{cwd_json}}}}}\n\
             {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_complete\",\"error\":\"cargo test failed\"}}}}\n"
        ),
    )
    .unwrap();
    // Unrelated Codex session that must NEVER leak into `repo`
    fs::write(
        codex_day.join("rollout-other.jsonl"),
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":{other_json}}}}}\n\
             {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_complete\",\"last_agent_message\":\"secret other project\"}}}}\n"
        ),
    )
    .unwrap();

    let log_file = proj_dir.join("session1.jsonl");
    let content = format!(
        "{{\"type\":\"assistant\",\"cwd\":{cwd_json},\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"pytest -q\"}}}}]}}}}\n\
         {{\"type\":\"user\",\"cwd\":{cwd_json},\"message\":{{\"content\":[{{\"type\":\"tool_result\",\"is_error\":true,\"content\":\"AssertionError in test_auth\"}}]}}}}\n"
    );
    fs::write(&log_file, content).unwrap();

    // Private project marker must block passive ingestion even when allow_transcripts is true.
    fs::write(repo.join(".private-project"), "isolated=true\n").unwrap();
    assert_eq!(
        ingest_passive_transcripts(&repo, true, Some(&claude_root), Some(&codex_root)).unwrap(),
        0
    );

    // Removing private marker allows strictly scoped ingestion once (2 Claude + 1 Codex; 0 from unrelated repo).
    fs::remove_file(repo.join(".private-project")).unwrap();
    assert_eq!(
        ingest_passive_transcripts(&repo, true, Some(&claude_root), Some(&codex_root)).unwrap(),
        3
    );
    assert_eq!(
        ingest_passive_transcripts(&repo, true, Some(&claude_root), Some(&codex_root)).unwrap(),
        0
    );
    let md = refresh_state_md(&repo).unwrap();
    assert!(md.contains("cargo test failed"));
    assert!(!md.contains("secret other project"));
}

#[test]
fn cli_end_to_end_watch_daemon_once_record_resume_and_unwatch() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("daemon_home");
    let repo = tmp.path().join("demo_repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    let chk = env!("CARGO_BIN_EXE_chk");
    let run_chk = |args: &[&str]| {
        Command::new(chk)
            .args(args)
            .env("CHECKPOINT_DAEMON_HOME", &home)
            .output()
            .expect("run chk")
    };

    let w = run_chk(&["watch", repo.to_str().unwrap()]);
    assert!(w.status.success(), "{}", String::from_utf8_lossy(&w.stderr));
    assert!(String::from_utf8_lossy(&w.stdout).contains("WATCHING:"));

    let l = run_chk(&["list"]);
    assert!(l.status.success());
    assert!(String::from_utf8_lossy(&l.stdout).contains("demo_repo"));

    // Modify a tracked file and run a single deterministic daemon sweep.
    fs::write(repo.join("src/app.py"), "def version():\n    return 2\n").unwrap();
    let d = run_chk(&["daemon", "--once"]);
    assert!(d.status.success(), "{}", String::from_utf8_lossy(&d.stderr));
    assert!(String::from_utf8_lossy(&d.stdout).contains("snapshots=1"));

    // Heartbeat must exist and parse cleanly.
    let hb_path = home.join("heartbeat.json");
    assert!(hb_path.is_file());
    let hb: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&hb_path).unwrap()).unwrap();
    assert_eq!(hb["watched_count"], 1);

    // Explicit record + resume flow.
    let rec = run_chk(&[
        "record",
        repo.to_str().unwrap(),
        "--kind",
        "working",
        "--summary",
        "API v2 verified",
        "--next",
        "Add rate limit test",
    ]);
    assert!(
        rec.status.success(),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );

    let res = run_chk(&["resume", repo.to_str().unwrap()]);
    assert!(res.status.success());
    let res_out = String::from_utf8_lossy(&res.stdout);
    assert!(res_out.contains("API v2 verified"));
    assert!(res_out.contains("Add rate limit test"));

    let u = run_chk(&["unwatch", repo.to_str().unwrap()]);
    assert!(u.status.success());
    assert!(String::from_utf8_lossy(&u.stdout).contains("UNWATCHED:"));
}

#[test]
fn rollback_preserves_staged_index_protects_oldest_ref_and_guards_oversized_files() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_git_repo(repo);

    // Take 5 rapid same-second snapshots (max_refs = 5) so ordering and pruning are stressed.
    let mut created_refs = Vec::new();
    for i in 1..=5 {
        fs::write(
            repo.join("src/app.py"),
            format!("def version():\n    return {i}\n"),
        )
        .unwrap();
        let out = create_shadow_snapshot(repo, &format!("v{i}"), 5, false).unwrap();
        match out {
            SnapshotOutcome::Created { ref_name, .. } => created_refs.push(ref_name),
            other => panic!("expected Created for v{i}, got {other:?}"),
        }
    }
    let listed = list_checkpoint_refs(repo);
    assert_eq!(listed.len(), 5);
    assert_eq!(
        listed[0], created_refs[4],
        "newest ref must sort first deterministically"
    );
    let oldest_ref = created_refs[0].clone();

    // Stage an unrelated file in the user's REAL `.git/index`.
    fs::write(repo.join("user_staged.txt"), "do not clobber\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "user_staged.txt"])
        .current_dir(repo)
        .output()
        .unwrap()
        .status
        .success());

    // Roll back to the OLDEST ref when already at max_refs=5: must NOT prune oldest_ref before restore
    // and must NOT overwrite `.git/index`.
    let applied = rollback_to_ref(repo, &oldest_ref, true, 5).unwrap();
    assert!(applied.contains("Safety backup saved"));
    assert!(fs::read_to_string(repo.join("src/app.py"))
        .unwrap()
        .contains("return 1"));

    let cached = Command::new("git")
        .args(["diff", "--cached", "--name-only"])
        .current_dir(repo)
        .output()
        .unwrap();
    let cached_str = String::from_utf8_lossy(&cached.stdout);
    assert!(
        cached_str.contains("user_staged.txt"),
        "real .git/index was clobbered"
    );
    assert!(
        !cached_str.contains("src/app.py"),
        "rollback leaked into .git/index"
    );

    // Oversized (>10 MB) working file guard must abort rollback unless --force is passed.
    let big = vec![b'A'; 10 * 1024 * 1024 + 1024];
    fs::write(repo.join("src/app.py"), &big).unwrap();
    let blocked = rollback_to_ref(repo, &oldest_ref, true, 5);
    assert!(
        blocked.is_err(),
        "expected oversized file guard to abort rollback"
    );
    assert_eq!(
        fs::metadata(repo.join("src/app.py")).unwrap().len(),
        big.len() as u64
    );
}

#[test]
fn process_repo_once_snapshots_before_ingesting_verify_pass_event() {
    use checkpoint_daemon::registry::WatchedRepo;
    use checkpoint_daemon::watcher::process_repo_once;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_git_repo(repo);

    // Baseline v1 snapshot.
    assert!(matches!(
        create_shadow_snapshot(repo, "v1 baseline", 50, false).unwrap(),
        SnapshotOutcome::Created { .. }
    ));

    // Agent fixes code to v2 and runs verify.py (PASS) BEFORE debounce snapshot runs.
    fs::write(
        repo.join("src/app.py"),
        "def version():\n    return 2  # verified fix\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join(".checkpoints")).unwrap();
    fs::write(
        repo.join(".checkpoints/events.jsonl"),
        "{\"kind\":\"verify\",\"status\":\"PASS\",\"exit_code\":0,\"summary\":\"v2 tests green\"}\n",
    )
    .unwrap();

    let entry = WatchedRepo {
        path: repo.to_path_buf(),
        added_at: "2026-12-23T00:00:00Z".to_string(),
        allow_transcripts: false,
        max_refs: 50,
    };
    let (snapped, ingested) = process_repo_once(&entry, "periodic receipt check", false).unwrap();
    assert!(
        snapped,
        "pending verify event must snapshot passing code first"
    );
    assert_eq!(ingested, 1);

    let working_ref = find_last_working_ref(repo).expect("working ref must exist");

    // Break working tree to v3, then restore --last-working -> must restore v2, NOT stale v1!
    fs::write(
        repo.join("src/app.py"),
        "def version():\n    return 3  # broken\n",
    )
    .unwrap();
    rollback_to_ref(repo, &working_ref, true, 50).unwrap();
    assert!(fs::read_to_string(repo.join("src/app.py"))
        .unwrap()
        .contains("return 2"));
}

#[test]
fn instance_lock_prevents_concurrent_daemon_and_releases_on_drop() {
    use checkpoint_daemon::registry::ExclusiveFileLock;
    use std::time::Duration;

    let tmp = TempDir::new().unwrap();
    let lp = tmp.path().join("daemon.lock");

    let guard1 = ExclusiveFileLock::acquire_with_timeout(&lp, Duration::from_millis(50)).unwrap();
    let second = ExclusiveFileLock::acquire_with_timeout(&lp, Duration::from_millis(60));
    assert!(second.is_err(), "second lock must fail while first is held");
    drop(guard1);

    let guard2 = ExclusiveFileLock::acquire_with_timeout(&lp, Duration::from_millis(50));
    assert!(
        guard2.is_ok(),
        "lock must be re-acquirable immediately after drop"
    );
}

#[test]
fn passive_transcript_blocks_nested_private_repo_and_missing_cwd() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("parent_repo");
    let nested_private = repo.join("client_sub");
    fs::create_dir_all(&nested_private).unwrap();
    init_git_repo(&repo);
    fs::write(nested_private.join(".private-project"), "isolated=true\n").unwrap();

    let claude_root = tmp.path().join("claude_projects");
    let raw = repo.to_string_lossy().replace('\\', "/");
    let encoded = raw.replace(":/", "--").replace(['/', ':'], "-");
    let proj_dir = claude_root.join(encoded);
    fs::create_dir_all(&proj_dir).unwrap();

    let nested_cwd = serde_json::to_string(&nested_private.to_string_lossy().to_string()).unwrap();
    fs::write(
        proj_dir.join("session.jsonl"),
        format!(
            "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"no cwd line\"}}}}]}}}}\n\
             {{\"type\":\"assistant\",\"cwd\":{nested_cwd},\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"private child cmd\"}}}}]}}}}\n"
        ),
    )
    .unwrap();

    assert_eq!(
        ingest_passive_transcripts(&repo, true, Some(&claude_root), None).unwrap(),
        0
    );
}

#[cfg(windows)]
#[test]
fn windows_junction_to_secrets_dir_is_never_snapshotted() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_git_repo(repo);

    let secrets_dir = repo.join("secrets");
    fs::create_dir_all(&secrets_dir).unwrap();
    fs::write(secrets_dir.join("prod.json"), "{\"secret\":\"never\"}\n").unwrap();

    let link_dir = repo.join("public_link");
    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link_dir.to_str().unwrap(),
            secrets_dir.to_str().unwrap(),
        ])
        .output()
        .expect("mklink /J");
    assert!(mk.status.success(), "mklink /J failed: {:?}", mk);

    let snap = create_shadow_snapshot(repo, "junction check", 50, true).unwrap();
    let ref_name = match snap {
        SnapshotOutcome::Created { ref_name, .. } => ref_name,
        other => panic!("expected Created, got {other:?}"),
    };
    let tree_ls = Command::new("git")
        .args(["ls-tree", "-r", "--name-only", &ref_name])
        .current_dir(repo)
        .output()
        .unwrap();
    let files = String::from_utf8_lossy(&tree_ls.stdout);
    assert!(
        !files.contains("public_link"),
        "junction leaked into snapshot: {files}"
    );
    assert!(
        !files.contains("prod.json"),
        "secret leaked via junction: {files}"
    );
}

#[test]
fn cli_watch_sets_local_git_exclude_and_chk_run_tracks_pass_fail_with_zero_repo_diff() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("daemon_home");
    let repo = tmp.path().join("clean_repo");
    fs::create_dir_all(&repo).unwrap();

    // Initialize a repo WITHOUT `.checkpoints/` in `.gitignore` to prove zero repo diff.
    assert!(Command::new("git")
        .args(["init"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Test User"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo.join("hello.txt"), "v1\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "-A"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success());

    let chk = env!("CARGO_BIN_EXE_chk");
    let run_chk = |args: &[&str]| {
        Command::new(chk)
            .args(args)
            .env("CHECKPOINT_DAEMON_HOME", &home)
            .output()
            .expect("run chk")
    };

    // 1. chk watch must configure .git/info/exclude so git status stays 100% clean.
    let w = run_chk(&["watch", repo.to_str().unwrap()]);
    assert!(w.status.success(), "{}", String::from_utf8_lossy(&w.stderr));
    assert!(String::from_utf8_lossy(&w.stdout).contains("EXCLUDE:"));
    let st = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&st.stdout).trim(),
        "",
        "chk watch must never dirty git status or .gitignore"
    );

    // 2. chk run PASS records verified working milestone and returns exit 0.
    let pass_out = run_chk(&[
        "run",
        "-C",
        repo.to_str().unwrap(),
        "--",
        "git",
        "--version",
    ]);
    assert!(pass_out.status.success());

    // 3. chk run FAIL preserves non-zero exit code and redacts secret tokens in command args.
    let fake_tok = format!("{}{}", "sk_live_", "abcdefghijklmnopqrstuv");
    let fail_out = run_chk(&[
        "run",
        "-C",
        repo.to_str().unwrap(),
        "--",
        "git",
        "rev-parse",
        "--verify",
        &fake_tok,
    ]);
    assert!(
        !fail_out.status.success(),
        "chk run must propagate child failure exit code"
    );

    let state = fs::read_to_string(repo.join(".checkpoints/STATE.md")).unwrap();
    assert!(state.contains("PASS"));
    assert!(state.contains("FAIL"));
    assert!(state.contains("[REDACTED_SECRET]"));
    assert!(!state.contains(&fake_tok));

    // 4. chk status shows daemon line + repo verdict cleanly.
    let status_out = run_chk(&["status"]);
    assert!(status_out.status.success());
    let status_txt = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_txt.contains("DAEMON ["));
    assert!(status_txt.contains("clean_repo"));
}
