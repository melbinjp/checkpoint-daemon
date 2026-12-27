//! Headless background daemon binary (`chkd`).
//! Uses the Windows GUI subsystem so Windows Task Scheduler never allocates
//! a console window on the desktop.

#![cfg_attr(windows, windows_subsystem = "windows")]

use checkpoint_daemon::registry::append_daemon_log;
use checkpoint_daemon::watcher::run_daemon;
use std::process::ExitCode;

fn main() -> ExitCode {
    let debounce_ms = std::env::var("CHECKPOINT_DEBOUNCE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(2500);
    let tick_secs = std::env::var("CHECKPOINT_TICK_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10);

    match run_daemon(debounce_ms, tick_secs) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            append_daemon_log(&format!("exit: {err}"));
            ExitCode::FAILURE
        }
    }
}
