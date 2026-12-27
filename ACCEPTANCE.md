# Acceptance Criteria

## Committed Requirements
- `chk` and `chkd` track watched repositories without requiring provider-specific hooks.
- Shadow snapshots use an isolated `GIT_INDEX_FILE` and `refs/checkpoints/*`, never mutating the user's staging index, `git log`, or active branch.
- Secret files (`.env*`, `secrets/`, `*.pem`, `*.key`, `*.jks`) are never staged into shadow snapshots, and inline secret patterns are redacted before writing `journal.jsonl`, `STATE.md`, or commit messages.
- Verification receipts appended to `.checkpoints/events.jsonl` update `Last Verified Working` or `Tried & Failed` in `.checkpoints/STATE.md` automatically.
- Passive session-log tailing stays strictly isolated per watched repository, respects `.private-project`, and never blocks core filesystem/git checkpointing when absent or unreadable.
- `chkd` allocates zero Windows console windows (`windows_subsystem = "windows"`), enforces single-instance locking, spawns child `git` processes with `CREATE_NO_WINDOW`, and writes a live `heartbeat.json`.
- `chk rollback` defaults to a read-only diff and takes a pre-rollback safety snapshot before `--apply`.
