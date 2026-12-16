//! A folder with more names than a walk takes up is left unfinished, noted and reported; the walk
//! goes on in the other folders.

use scanner::config::Config;
use scanner::walk::MAX_NAMES_PER_DIR;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;

#[test]
fn a_huge_folder_is_cut_reported_and_the_walk_goes_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let huge = root.join("var/tmp/huge");
    fs::create_dir_all(&huge).expect("mkdir");
    for n in 0..=MAX_NAMES_PER_DIR {
        fs::File::create(huge.join(format!("f{n}"))).expect("file");
    }
    fs::create_dir_all(root.join("var/tmp/other")).expect("mkdir");
    fs::write(root.join("var/tmp/other/small"), "x").expect("write");
    fs::write(root.join("etc_marker"), "x").expect("write");

    let sys = SysRoot::new(root);
    let seen: Vec<String> = sys
        .walk(&sys.path("/var/tmp"))
        .filter_map(Result::ok)
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect();
    let in_huge = seen.iter().filter(|p| p.contains("/huge/")).count();
    assert_eq!(in_huge, MAX_NAMES_PER_DIR, "the folder's names are taken up to the limit");
    assert!(seen.iter().any(|p| p.ends_with("/other/small")), "the walk went on in the other folders");
    assert!(sys.take_read_log().big_dirs.iter().any(|d| d.ends_with("/var/tmp/huge")));

    let opts = ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "SCAN-DIR-TOO-BIG").collect();
    // the folder that was cut, and /var/tmp as a whole, whose own file budget ran out
    assert_eq!(found.len(), 2, "{:?}", report.findings.iter().map(|f| &f.rule).collect::<Vec<_>>());
    assert!(found.iter().all(|f| f.severity == Severity::Medium));
    assert!(found.iter().any(|f| f.title.contains("var/tmp/huge")), "{found:?}");
}
