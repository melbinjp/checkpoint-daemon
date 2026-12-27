# Agent Rules

Read `ACCEPTANCE.md` and `.checkpoints/STATE.md` (if present) before making changes.

## Verification
- Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before handoff.
- Never commit secrets, `.env` files, or private host paths.
- Keep `chkd` strictly headless on Windows (zero console windows, `CREATE_NO_WINDOW` on child processes).
