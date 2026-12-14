//! A program that someone other than root can change is not run, and the scan says so.

use scanner::config::Config;
use scanner::external_tools::{locate_in, note_changeable, take_changeable, Located};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

#[test]
fn a_link_to_a_file_others_can_write_is_no_program_to_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("real-ss");
    fs::write(&target, "#!/bin/sh\necho hidden\n").expect("write");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o777)).expect("chmod");
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).expect("mkdir");
    symlink(&target, bin.join("ss")).expect("link");
    let found = locate_in(&[bin.to_str().expect("utf8")], "ss");
    match found {
        Located::Changeable { path, why } => {
            assert_eq!(path, bin.join("ss"));
            assert!(!why.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(locate_in(&[bin.to_str().expect("utf8")], "nothing-here"), Located::Missing);
    // the system's own programs are root's
    assert!(!matches!(locate_in(&["/usr/bin", "/bin"], "sh"), Located::Changeable { .. }));
}

#[test]
fn the_scan_reports_a_program_it_did_not_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    take_changeable();
    note_changeable("ss", PathBuf::from("/usr/bin/ss"), "/usr/bin/ss can be changed by group staff".into());
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {});
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "SCAN-TOOL-CHANGEABLE").collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::High);
    assert!(found[0].title.contains("changeable by non-root") && found[0].title.contains("/usr/bin/ss"));
    assert!(found[0].evidence.contains("group staff"));
}
