//! A scan that could not look at what it should is never "clean": its verdict and exit code say so,
//! and a module that says it could not look at something is `limited`.

use scanner::config::Config;
use scanner::modules::Collector;
use scanner::report::{VerdictLevel, EXIT_INCOMPLETE};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};

fn scan(modules: &[ModuleId], baseline: Option<std::path::PathBuf>) -> scanner::report::Report {
    let dir = tempfile::tempdir().expect("tempdir");
    let opts = ScanOptions { modules: modules.to_vec(), baseline_compare: baseline, ..ScanOptions::default() };
    run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_failed_core_module_with_no_findings_is_incomplete_not_clean() {
    let mut report = scan(&[ModuleId::NetProc], None);
    report.findings.clear();
    report.finalize();
    assert_eq!(report.exit_code(), 0);
    assert_ne!(report.verdict().level, VerdictLevel::Incomplete);
    // the module panicked: the scan records it as failed
    report.module_status[0].outcome = "failed".into();
    assert_eq!(report.exit_code(), EXIT_INCOMPLETE);
    assert_eq!(report.exit_code(), 3);
    let verdict = report.verdict();
    assert_eq!(verdict.level, VerdictLevel::Incomplete);
    assert!(verdict.headline.starts_with("Scan incomplete"), "{}", verdict.headline);
    assert!(report.summary_line().starts_with("INCOMPLETE "), "{}", report.summary_line());
    assert!(scanner::nightly::Summary::of(&report).incomplete);
    assert!(report.to_html().contains("Scan incomplete"));
    // a failed module that is not a core one does not make it incomplete
    report.module_status[0].outcome = "complete".into();
    report.module_status.push(scanner::report::ModuleStatus {
        module: "updates".into(),
        outcome: "failed".into(),
        ..Default::default()
    });
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn findings_still_come_first_when_the_scan_is_also_incomplete() {
    let mut report = scan(&[ModuleId::NetProc], None);
    report.module_status[0].outcome = "failed".into();
    report.summary.high = 1;
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.verdict().level, VerdictLevel::Attention);
    assert!(report.verdict().detail.contains("also incomplete"), "{}", report.verdict().detail);
    report.summary.critical = 1;
    assert_eq!(report.exit_code(), 2);
    let _ = Severity::High;
}

#[test]
fn a_baseline_that_cannot_be_read_makes_it_incomplete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("no-baseline.json");
    let mut report = scan(&[ModuleId::NetProc], Some(missing));
    assert!(report.baseline_unreadable);
    report.findings.clear();
    report.finalize();
    assert_eq!(report.exit_code(), 3);
    assert_eq!(report.verdict().level, VerdictLevel::Incomplete);
}

#[test]
fn a_module_that_says_it_could_not_look_is_limited() {
    let mut col = Collector::default();
    col.note("an ordinary note");
    assert!(col.gaps.is_empty());
    col.gap("Firewall: NOT CHECKED – the loaded rules could not be read");
    assert_eq!(col.gaps.len(), 1);
    assert_eq!(col.notes.len(), 2);
    // in a scan: a root with no /etc/passwd leaves the per-user checks undone, and the module says so
    let report = scan(&[ModuleId::Persistence], None);
    let status = report.module_status.iter().find(|s| s.module == "persistence").expect("status");
    assert_eq!(status.outcome, "limited", "{status:?}");
    assert!(status.gaps.iter().any(|g| g.contains("/etc/passwd")), "{status:?}");
}
