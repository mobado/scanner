//! An automatic baseline is saved or completed only from a scan in which every core module looked at
//! everything: what a limited or failed module did not see would be counted as known the next night.
//! Made-up reports and a temporary folder; nothing on the real system is read or changed.

use scanner::autobaseline::{auto_save_to, AutoBaseline};
use scanner::report::{ModuleStatus, Report};
use scanner::ModuleId;

const CORE: [&str; 5] = ["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session"];

/// A clean scan as root of the whole machine, in which `outcome` is how `module` went.
fn report(module: &str, outcome: &str) -> Report {
    let mut r = Report { scan_root: "/".into(), running_as_root: true, ..Report::default() };
    r.modules = CORE.iter().map(|m| m.to_string()).collect();
    r.module_status = CORE
        .iter()
        .map(|m| ModuleStatus {
            module: m.to_string(),
            outcome: if *m == module { outcome } else { "complete" }.to_string(),
            gaps: if *m == module && outcome != "complete" { vec!["something".into()] } else { Vec::new() },
            duration_ms: 1,
        })
        .collect();
    r.finalize();
    r
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn a_complete_scan_saves_the_baseline() {
    let dir = dir();
    let path = dir.path().join("baseline.json");
    assert!(matches!(auto_save_to(&report("net_proc", "complete"), &path), AutoBaseline::Saved(_)));
    assert!(path.exists());
}

#[test]
fn a_limited_core_module_saves_nothing_and_the_report_says_which() {
    for module in CORE {
        let dir = dir();
        let path = dir.path().join("baseline.json");
        match auto_save_to(&report(module, "limited"), &path) {
            AutoBaseline::Skipped(why) => assert!(why.contains(module) && why.contains("limited"), "{why}"),
            other => panic!("{module}: {other:?}"),
        }
        assert!(!path.exists());
    }
}

#[test]
fn a_failed_module_saves_nothing_either() {
    let dir = dir();
    let path = dir.path().join("baseline.json");
    // (a failed module is not among those that ran)
    let mut r = report("fs_perms", "failed");
    r.modules.retain(|m| m != "fs_perms");
    match auto_save_to(&r, &path) {
        AutoBaseline::Skipped(why) => assert!(why.contains("fs_perms"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(!path.exists());
}

#[test]
fn an_existing_baseline_is_not_completed_from_a_limited_scan() {
    let dir = dir();
    let path = dir.path().join("baseline.json");
    // a baseline made by a quick scan, without the file system walk
    let mut quick = report("net_proc", "complete");
    quick.modules.retain(|m| m != "fs_perms");
    scanner::baseline::Baseline::from_report(&quick).save(&path).expect("save");
    let before = std::fs::read(&path).expect("read");
    // a scan that includes fs_perms but did not see all of it
    assert!(!matches!(auto_save_to(&report("fs_perms", "limited"), &path), AutoBaseline::Completed(..)));
    assert_eq!(std::fs::read(&path).expect("read"), before, "the baseline is as it was");
    // and a complete one completes it
    assert!(matches!(auto_save_to(&report("net_proc", "complete"), &path), AutoBaseline::Completed(..)));
    let _ = ModuleId::CORE;
}
