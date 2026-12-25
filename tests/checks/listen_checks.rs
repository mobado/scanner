//! The listener on a user's bus never makes the scan wait without a limit.

use scanner::config::Config;
use scanner::modules::wallet::listen_with;
use scanner::modules::ScanCtx;
use scanner::SysRoot;
use std::time::{Duration, Instant};

#[test]
fn a_listener_that_ignores_sigterm_does_not_hang_listen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cfg, sys) = (Config::default(), SysRoot::new(dir.path()));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: false,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    let began = Instant::now();
    // a program that ignores SIGTERM and sleeps (an ignored signal stays ignored through exec)
    let heard = listen_with(
        &ctx,
        1000,
        1000,
        "unix:path=/nonexistent",
        2,
        "/usr/bin/sh".into(),
        vec!["-c".into(), "trap '' TERM; exec sleep 100".into()],
    );
    assert!(began.elapsed() < Duration::from_secs(2 + 6), "took {:?}", began.elapsed());
    // it heard nothing, and that is no failure: the listener ran for its time
    assert!(heard.is_some());
}

/// The most memory the process has held, in KiB.
fn peak_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .expect("VmHWM")
}

#[test]
fn a_listener_that_writes_without_end_and_without_a_line_break_is_stopped_in_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cfg, sys) = (Config::default(), SysRoot::new(dir.path()));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: false,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    let (began, peak) = (Instant::now(), peak_kib());
    // 200 MB on one line, then silence for longer than the listening time
    let heard = listen_with(
        &ctx,
        1000,
        1000,
        "unix:path=/nonexistent",
        30,
        "/usr/bin/sh".into(),
        vec!["-c".into(), "head -c 200000000 /dev/zero | tr '\\0' a; exec sleep 100".into()],
    );
    assert!(began.elapsed() < Duration::from_secs(10), "took {:?}", began.elapsed());
    assert!(peak_kib() < peak + 64 * 1024, "memory grew from {peak} KiB to {} KiB", peak_kib());
    assert!(heard.is_some());
    let notes = sys.take_cut_short();
    assert!(notes.iter().any(|n| n.contains("stopped listening")), "{notes:?}");
}

fn quiet_ctx_listen(secs: u64, script: &str) -> Option<usize> {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cfg, sys) = (Config::default(), SysRoot::new(dir.path()));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: false,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    listen_with(
        &ctx,
        1000,
        1000,
        "unix:path=/nonexistent",
        secs,
        "/usr/bin/sh".into(),
        vec!["-c".into(), script.into()],
    )
    .map(|heard| heard.len())
}

#[test]
fn a_quiet_listener_that_ends_when_its_time_is_up_ran_and_one_that_ends_at_once_did_not() {
    // `timeout` stops the listener at the end of its time, a moment before the scanner looks: a
    // listener that heard nothing and was stopped then has run its time, however late the scanner
    // looks (on a busy computer `timeout` may have ended it and itself by then)
    assert_eq!(quiet_ctx_listen(2, "exec sleep 100"), Some(0));
    // the same, made certain: the listener's process has ended long before the scanner looks,
    // while its output stayed open for nearly all of its time
    assert_eq!(quiet_ctx_listen(2, "(sleep 1.8) & exit 0"), Some(0));
    // one that ends at once, saying nothing, could not listen
    assert_eq!(quiet_ctx_listen(2, "exit 1"), None);
}
