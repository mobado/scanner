//! What a packed file unpacks to is read up to a limit, and what is left out is said: a few kilobytes
//! of `.gz` on a disk that is examined can unpack to more than the computer's memory.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::apt_history::read_log;
use scanner::SysRoot;
use std::fs;
use std::process::Command;

#[test]
fn a_packed_log_that_unpacks_to_more_than_the_limit_is_cut_and_said() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logs = dir.path().join("var/log/apt");
    fs::create_dir_all(&logs).expect("mkdir");
    fs::write(logs.join("history.log.1"), "x".repeat(100_000)).expect("write");
    let packed = Command::new("/usr/bin/gzip").arg(logs.join("history.log.1")).status().expect("gzip");
    assert!(packed.success());
    let sys = SysRoot::new(dir.path());
    let mut notes = Vec::new();
    let whole = read_log(&sys, &mut notes, "/var/log/apt/history.log.1.gz").expect("read");
    assert_eq!(whole.len(), 100_000);
    assert!(sys.take_cut_short().is_empty(), "nothing was left out");
    sys.set_packed_limit(1000);
    let part = read_log(&sys, &mut notes, "/var/log/apt/history.log.1.gz").expect("read");
    assert_eq!(part.len(), 1000);
    let said = sys.take_cut_short();
    assert!(said.iter().any(|n| n.contains("history.log.1.gz") && n.contains("1000 bytes")), "{said:?}");
}
