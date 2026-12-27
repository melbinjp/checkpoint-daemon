# checkpoint-daemon (`chk` / `chkd`)

Hookless Rust daemon and CLI that track working-tree changes, shadow Git
snapshots, and verification results so an agent or developer can resume work
from disk.

## How it works

No provider-specific hooks are required.

1. **OS filesystem watcher (`notify`):** Debounces file edits and creates
   deduplicated shadow Git snapshots (`refs/checkpoints/*`) with an isolated
   `GIT_INDEX_FILE`. It does not lock `.git/index`, does not add commits to
   `git log`, and excludes `.env*`, `secrets/`, and key files.
2. **Git and verification receipts:** Detects commits and branch moves through
   `.git/logs/HEAD`, and reads verification results appended to
   `.checkpoints/events.jsonl`.
3. **Resume card:** Atomically updates `<project>/.checkpoints/STATE.md`
   (under 4 KB, ignored by Git, inline secrets redacted). The file lists
   **Last Verified Working**, **Tried & Failed**, **Recent Attempts**, and
   rollback commands.
4. **Headless Windows daemon (`chkd`):** Built with
   `windows_subsystem = "windows"` and `CREATE_NO_WINDOW` on child Git calls so
   it does not open a console window.

## Commands

```powershell
chk watch <repo_dir>                     # register repo, add local .git/info/exclude (zero repo diff)
chk unwatch <repo_dir>                   # stop watching repo
chk status                               # daemon health and status of all watched repos
chk list                                 # show watched repos and checkpoint counts
chk run [-C <repo_dir>] -- <cmd...>      # run a test/verify command and record PASS/FAIL
chk resume [repo_dir]                    # ingest pending events and print STATE.md
chk record [repo_dir] --kind failed --summary "Approach A broke SQLite lock" --next "Use WAL"
chk snapshot [repo_dir] --reason "pre-refactor"
chk rollback [repo_dir] --last-working   # dry-run diff (pass --apply to restore safely)
chk health --json                        # verify daemon PID and heartbeat freshness
chkd                                     # headless background daemon
```

## Measured Local Benchmarks

Measured on Windows (NT 10.0.26300.0, AMD64, Intel Core Ultra 5 125H) with
`cargo build --release` (`opt-level = 3`, `lto = "thin"`, `strip = true`,
`rustc 1.100.1`, `git 2.49.0.windows.1`):

- `chk.exe` release binary size: 2,483,200 bytes (2.37 MB)
- `chkd.exe` release binary size: 1,951,744 bytes (1.86 MB)
- `chk snapshot` end-to-end latency on a 10-file temporary Git repository
  (median over 5 runs, one file edited per run): 5,233.3 ms
  (runs: 4,638.2 ms, 5,109.3 ms, 5,233.3 ms, 5,524.5 ms, 6,138.5 ms).
  Each invocation spawns child `git.exe` processes; on Windows, process startup
  accounts for most of this time.
- `.checkpoints/STATE.md` size on that repository: 1,339 bytes

## Build and Verify

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## License

MIT. See [LICENSE](LICENSE).
