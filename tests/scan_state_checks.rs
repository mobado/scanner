//! What a scan notes while it runs belongs to that scan: not to an earlier one, and not to another
//! thread (tests run side by side).

use scanner::config::Config;
use scanner::external_tools::{note_changeable, take_changeable};
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::path::PathBuf;

#[test]
fn a_program_noted_before_the_scan_is_not_blamed_on_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    note_changeable("ss", PathBuf::from("/usr/bin/ss"), "it is writable by group 1000".into());
    let opts = ScanOptions { modules: vec![ModuleId::Kernel], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {});
    assert!(!report.findings.iter().any(|f| f.rule == "SCAN-TOOL-CHANGEABLE"), "{:?}", report.findings);
    // and what was noted is gone: the scan started with nothing
    assert!(take_changeable().is_empty());
}

#[test]
fn what_another_thread_noted_is_not_taken_by_this_one() {
    std::thread::spawn(|| note_changeable("nft", PathBuf::from("/usr/sbin/nft"), "writable".into()))
        .join()
        .expect("thread");
    assert!(take_changeable().is_empty(), "another thread's note is its own");
    note_changeable("ip", PathBuf::from("/usr/sbin/ip"), "writable".into());
    assert_eq!(take_changeable().len(), 1);
}
