//! dpkg's records are read once for a scan: two parts of one report must not judge a file by two
//! versions of them. The next scan reads them again.

use scanner::SysRoot;
use std::sync::Arc;

#[test]
fn the_records_are_kept_until_the_next_scan_starts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let first = sys.dpkg_index();
    assert!(Arc::ptr_eq(&first, &sys.dpkg_index()));
    sys.reset_dpkg_index(); // what a scan does when it starts
    assert!(!Arc::ptr_eq(&first, &sys.dpkg_index()), "the next scan reads them again");
    assert_eq!(sys.dpkg_index_builds(), 2);
}

#[test]
#[ignore = "takes over two minutes: cargo test --test dpkg_index_checks -- --ignored"]
fn a_scan_that_runs_for_a_long_time_still_has_one_index() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let first = sys.dpkg_index();
    std::thread::sleep(std::time::Duration::from_secs(121));
    assert!(Arc::ptr_eq(&first, &sys.dpkg_index()), "the records were read again in the middle of a scan");
}
