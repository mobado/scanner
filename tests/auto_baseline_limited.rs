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
            ..Default::default()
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

/// `limited` with the gaps `said`, of which `outside` concern nothing the baseline records.
fn limited(module: &str, said: &[&str], outside: &[&str]) -> Report {
    let mut r = report(module, "limited");
    let status = r.module_status.iter_mut().find(|s| s.module == module).expect("status");
    status.gaps = said.iter().map(|g| g.to_string()).collect();
    status.not_in_baseline = outside.iter().map(|g| g.to_string()).collect();
    r
}

#[test]
fn a_gap_in_a_check_that_the_baseline_does_not_record_does_not_stop_it() {
    let dir = dir();
    let path = dir.path().join("baseline.json");
    let scheduler = "/proc/sched_debug could not be read – the scheduler comparison was skipped";
    let r = limited("net_proc", &[scheduler], &[scheduler]);
    assert!(
        matches!(auto_save_to(&r, &path), AutoBaseline::Saved(_)),
        "a limited module whose only gap is outside the baseline"
    );
    assert!(path.exists());
}

#[test]
fn a_gap_in_what_the_baseline_records_stops_it_and_the_note_names_the_gap() {
    let dir = dir();
    let path = dir.path().join("baseline.json");
    let scheduler = "/proc/sched_debug could not be read";
    let listeners = "/proc/net/tcp6 could not be read – listening ports were not all seen";
    let r = limited("net_proc", &[scheduler, listeners], &[scheduler]);
    match auto_save_to(&r, &path) {
        AutoBaseline::Skipped(why) => {
            assert!(why.contains("net_proc") && why.contains("/proc/net/tcp6"), "{why}");
            assert!(!why.contains("sched_debug"), "the gap that did not stop it is not named: {why}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!path.exists());
}

#[test]
fn the_gaps_that_come_on_an_ordinary_night_are_marked_as_outside_the_baseline() {
    // the three the review named: the scheduler comparison, the sound server, an EnvironmentFile with a specifier
    for (file, near) in [
        ("src/modules/net_proc/hidden.rs", "/proc/sched_debug and /sys/kernel/debug/sched/debug could not be read"),
        ("src/modules/desktop_session/media.rs", "Recording: NOT CHECKED"),
        ("src/modules/persistence/systemd.rs", "it names an instance or a specifier"),
    ] {
        let source = std::fs::read_to_string(file).expect("source");
        let at = source.find(near).unwrap_or_else(|| panic!("{near} in {file}"));
        // the call that says the gap is the one just before its text
        assert!(source[at.saturating_sub(120)..at].contains("gap_outside_baseline"), "{file}");
    }
}

#[test]
fn a_scan_reports_which_of_its_gaps_are_outside_the_baseline() {
    use scanner::config::Config;
    use scanner::{run_scan, ScanOptions, SysRoot};
    let dir = dir();
    // a made-up system without the scheduler's debug file: a gap, but not one the baseline holds
    std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir");
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {});
    let status = report.module_status.iter().find(|s| s.module == "net_proc").expect("status");
    let scheduler: Vec<&String> = status.gaps.iter().filter(|g| g.contains("sched_debug")).collect();
    assert_eq!(scheduler.len(), 1, "{:?}", status.gaps);
    assert!(status.not_in_baseline.contains(scheduler[0]), "{:?}", status.not_in_baseline);
}
