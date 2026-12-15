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
