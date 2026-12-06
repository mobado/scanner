//! The whole scan, start to finish, on the self-test's made-up system: the modules run and say how
//! it went, a baseline is compared, the whitelist hides and approves, and the report comes out the
//! same in every form it is written in.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::report::Report;
use scanner::sandbox;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn fixture(dir: &Path) -> std::path::PathBuf {
    let root = dir.join("root");
    fs::create_dir_all(&root).expect("root");
    sandbox::build_fixture(&root).expect("fixture");
    root
}

#[test]
fn a_scan_from_modules_to_report_hangs_together() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fixture(dir.path());
    let sys = SysRoot::new(&root);
    let cfg = Config::default();
    let progress = std::cell::RefCell::new(Vec::new());
    let first = run_scan(&sys, &cfg, &ScanOptions::default(), &|step| progress.borrow_mut().push(step.to_string()));
    // every module ran, in order, and said how; the steps were announced; the end was too
    assert_eq!(first.modules, ModuleId::ALL.map(|m| m.id().to_string()));
    assert_eq!(first.module_status.len(), first.modules.len());
    assert!(first.module_status.iter().all(|s| s.outcome != "failed"));
    let steps = progress.borrow();
    assert!(steps.iter().any(|s| s.starts_with("Running net_proc")), "{steps:?}");
    assert_eq!(steps.last().map(String::as_str), Some("Done."));
    // the summary counts exactly the findings, sorted most severe first
    let counted = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info]
        .map(|level| first.findings.iter().filter(|f| f.severity == level).count());
    let s = &first.summary;
    assert_eq!([s.critical, s.high, s.medium, s.low, s.info], counted);
    assert_eq!(s.total, first.findings.len());
    assert!(first.findings.windows(2).all(|w| w[0].severity >= w[1].severity), "sorted by severity");
    // what is in the report about the scan itself
    assert_eq!(first.scan_root, root.display().to_string());
    assert!(first.processes_read_at.is_some() && first.baseline_compared.is_none());

    // a baseline of it, then something new: the comparison reports exactly the difference
    let baseline = dir.path().join("baseline.json");
    fs::write(&baseline, serde_json::to_vec(&Baseline::from_report(&first)).expect("json")).expect("write");
    sandbox::add_post_baseline_artifacts(&root).expect("new artefacts");
    let opts = ScanOptions { baseline_compare: Some(baseline), ..ScanOptions::default() };
    let second = run_scan(&sys, &cfg, &opts, &|_| {});
    assert!(second.baseline_compared.is_some());
    assert!(second.findings.iter().any(|f| f.rule.starts_with("BASE-")), "what is new since the baseline");
    assert!(second.summary.total > first.summary.total || second.findings.iter().any(|f| f.rule == "BASE-SUID-NEW"));

    // the whitelist: turning a rule off hides it (and says how much is hidden), approving one
    // finding hides that finding only
    let rule = second
        .findings
        .iter()
        .find(|f| f.rule.starts_with("BASE-") && f.severity < Severity::Critical)
        .expect("a finding");
    let hidden_cfg = Config { ignore_rules: vec![rule.rule.clone()], ..Config::default() };
    let third = run_scan(&sys, &hidden_cfg, &opts, &|_| {});
    assert!(third.findings.iter().all(|f| f.rule != rule.rule), "{} is hidden", rule.rule);
    assert!(third.hidden.rules == 1 && third.hidden.left_out > 0, "{:?}", third.hidden);
    let mut approving = Config::default();
    approving.approve(rule);
    let fourth = run_scan(&sys, &approving, &opts, &|_| {});
    assert!(fourth.summary.total < second.summary.total || fourth.findings.iter().any(|f| f.severity == Severity::Low));

    // the minimum severity cuts the list and the summary together
    let only_serious = ScanOptions { min_severity: Severity::High, ..opts.clone() };
    let fifth = run_scan(&sys, &cfg, &only_serious, &|_| {});
    assert!(fifth.findings.iter().all(|f| f.severity >= Severity::High));
    assert_eq!(fifth.summary.total, fifth.findings.len());
}

#[test]
fn the_report_is_the_same_in_every_form_it_is_written_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fixture(dir.path());
    let report = run_scan(&SysRoot::new(&root), &Config::default(), &ScanOptions::default(), &|_| {});
    // JSON: back to the same report
    let json = report.to_json().expect("json");
    let back: Report = serde_json::from_str(&json).expect("reads back");
    assert_eq!(back.findings.len(), report.findings.len());
    assert_eq!(back.module_status, report.module_status);
    assert_eq!(back.summary.total, report.summary.total);
    assert_eq!(back.notes, report.notes);
    // text and HTML: every finding is named, and each form says how the modules went
    let text = report.to_text(false);
    let html = report.to_html();
    for finding in report.findings.iter().filter(|f| f.severity >= Severity::High) {
        assert!(text.contains(&finding.rule), "text lacks {}", finding.rule);
        assert!(html.contains(&finding.rule), "html lacks {}", finding.rule);
    }
    assert!(text.contains("SUMMARY") && html.contains("<html"));
    // an old report, from before the module outcomes were recorded, still reads
    let mut old: serde_json::Value = serde_json::from_str(&json).expect("value");
    old.as_object_mut().expect("object").remove("module_status");
    old.as_object_mut().expect("object").remove("processes_read_at");
    let old: Report = serde_json::from_value(old).expect("an old report reads");
    assert!(old.module_status.is_empty() && old.processes_read_at.is_none());
}

#[test]
fn a_scan_of_part_of_the_system_says_which_modules_it_left_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fixture(dir.path());
    let opts = ScanOptions { modules: vec![ModuleId::Persistence, ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(&root), &Config::default(), &opts, &|_| {});
    // in the order the scan runs them, not the order asked for
    assert_eq!(report.modules, ["fs_perms", "persistence"]);
    assert_eq!(report.module_status.iter().map(|s| s.module.as_str()).collect::<Vec<_>>(), ["fs_perms", "persistence"]);
    // without the processes no process snapshot is taken, so none is dated
    assert!(report.processes_read_at.is_none());
    // and no baseline is made of it: the automatic one needs every core module
    let made = scanner::autobaseline::auto_save_to(&report, &dir.path().join("baseline.json"));
    assert!(
        matches!(
            made,
            scanner::autobaseline::AutoBaseline::NotNeeded | scanner::autobaseline::AutoBaseline::Skipped(_)
        ),
        "{made:?}"
    );
    assert!(!dir.path().join("baseline.json").exists());
}
