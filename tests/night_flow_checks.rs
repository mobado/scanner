//! The nightly run's order of things (`night::NightWatch`): the whitelist lock, what is read before
//! the scan, what is looked at after it, and what is recorded for the next night. Made-up files in a
//! temporary folder.

use scanner::config::Config;
use scanner::helper::{handle, watched_for, Mode, Places, Request};
use scanner::night::NightWatch;
use scanner::report::Report;
use scanner::watch::Watched;
use scanner::whitelist_file::lock_whitelist_waiting;
use scanner::SysRoot;
use std::fs;
use std::path::Path;
use std::time::Duration;

const SHORT: Duration = Duration::from_millis(60);

fn places(dir: &Path) -> Places {
    Places {
        root: SysRoot::new(dir.join("root")),
        whitelist: dir.join("etc/scanner/whitelist.toml"),
        baselines: dir.join("var/lib/scanner"),
        reports: dir.join("var/log/scanner"),
        last_scan: dir.join("var/lib/scanner/last-scan.json"),
        lock_dir: dir.join("run/scanner"),
        journal: false,
    }
}

/// A system where one night has run: the whitelist and the baseline are recorded.
fn after_a_first_night(dir: &Path) -> (Places, Watched) {
    let places = places(dir);
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    fs::write(&places.whitelist, Config::default().to_toml().expect("toml")).expect("write");
    fs::create_dir_all(&places.baselines).expect("mkdir");
    let w = watched_for(&places);
    let mut night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    let mut report = Report::default();
    night.after_scan(&mut report);
    assert!(night.finish(&report).is_empty());
    (places, w)
}

fn rules(report: &Report) -> Vec<&str> {
    report.findings.iter().map(|f| f.rule.as_str()).collect()
}

#[test]
fn the_lock_is_free_during_the_scan_and_held_from_the_look_afterwards_until_the_recording() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    let mut night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    // the scan runs: a change through the window can be made now
    assert!(lock_whitelist_waiting(&places.lock_dir, SHORT).is_ok(), "the lock is not held while the scan runs");
    let mut report = Report::default();
    night.after_scan(&mut report);
    // from the look afterwards to the recording nothing else may change the whitelist
    assert!(lock_whitelist_waiting(&places.lock_dir, SHORT).is_err(), "held until it has been recorded");
    night.finish(&report);
    assert!(lock_whitelist_waiting(&places.lock_dir, SHORT).is_ok(), "let go at the end");
}

#[test]
fn a_change_through_the_window_during_the_run_is_no_alarm_and_is_told_once_the_next_night() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    let mut night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    // while the scan runs, the window hides a rule
    let request = Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None };
    assert!(handle(&request, Mode::Change, Some(1001), &places).ok);
    let mut report = Report::default();
    night.after_scan(&mut report);
    assert!(rules(&report).is_empty(), "no alarm: {:?}", rules(&report));
    night.finish(&report);
    // the next night: one thing to tell, and then nothing
    let mut next = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    let mut report = Report::default();
    next.after_scan(&mut report);
    assert_eq!(rules(&report), ["CFG-WHITELIST-WINDOW"]);
    next.finish(&report);
    let mut third = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    let mut report = Report::default();
    third.after_scan(&mut report);
    assert!(rules(&report).is_empty(), "told once: {:?}", rules(&report));
}

#[test]
fn a_change_by_hand_during_the_run_is_reported_and_the_reference_is_left_as_it_was() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    let mut night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    fs::write(&places.whitelist, "ignore_rules = [\"NET-REVSHELL\"]\n").expect("by hand");
    let mut report = Report::default();
    night.after_scan(&mut report);
    assert!(rules(&report).contains(&"CFG-WHITELIST-CHANGED"), "{:?}", rules(&report));
    let said = night.finish(&report);
    assert!(said.iter().any(|m| m.contains("left as it was")), "{said:?}");
    // so it is reported again the next night
    let next = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    assert!(next.changed.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));
}

#[test]
fn a_run_that_cannot_get_the_lock_goes_on_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    // someone else holds the lock for the whole run
    let _held = lock_whitelist_waiting(&places.lock_dir, SHORT).expect("lock");
    let mut night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    let mut report = Report::default();
    night.after_scan(&mut report);
    let notes: Vec<&String> = report.notes.iter().filter(|n| n.contains("whitelist lock was not taken")).collect();
    assert_eq!(notes.len(), 2, "once for each time it was tried: {:?}", report.notes);
    // and it still recorded what it read, so that the next night has something to compare with
    assert!(night.finish(&report).is_empty());
    assert!(scanner::watch::check(&w).0.is_empty());
}

#[test]
fn a_run_that_is_not_the_nightly_run_reads_and_records_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    let before = fs::read(&w.whitelist_copy).expect("copy");
    fs::write(&places.whitelist, "ignore_rules = [\"NET-REVSHELL\"]\n").expect("by hand");
    let mut night = NightWatch::start(false, &w, &places.lock_dir, SHORT);
    assert!(night.baseline_read().is_none() && night.hold().is_none());
    let mut report = Report::default();
    night.after_scan(&mut report);
    assert!(rules(&report).is_empty());
    assert!(night.finish(&report).is_empty());
    assert_eq!(fs::read(&w.whitelist_copy).expect("copy"), before, "nothing was recorded");
}

#[test]
fn a_night_whose_scan_hangs_still_reports_what_the_watch_found_and_tells_it_again() {
    use scanner::scan::{OnHang, Stall, TimeLimits};
    use scanner::{ModuleId, ScanOptions};
    use std::sync::{mpsc, Arc};
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    // changed by hand before the night, with a secret in it
    fs::write(&places.whitelist, "ignore_rules = [\"NET-REVSHELL\"]\n# token=SECRETVALUE1234567\n").expect("by hand");
    let night = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    assert!(night.changed.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));

    let summary = dir.path().join("last-summary");
    let (sent, got) = mpsc::channel();
    let (found, summary_path) = (night.found_before(), summary.clone());
    let opts = ScanOptions {
        modules: vec![ModuleId::Persistence, ModuleId::Kernel],
        time: TimeLimits {
            test_times: Some((Duration::from_secs(1), Duration::from_secs(1))),
            test_stalls: vec![(ModuleId::Persistence, Stall::Never)],
            on_hang: Some(OnHang {
                write: Arc::new(move |mut report: Report| {
                    found.add_to(&mut report);
                    scanner::nightly::write_summary(&summary_path, &report, None).expect("summary");
                    let _ = sent.send(report);
                }),
                end_process: false,
            }),
            ..Default::default()
        },
        ..ScanOptions::default()
    };
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("root");
    std::thread::spawn(move || scanner::run_scan(&SysRoot::new(&root), &Config::default(), &opts, &|_| {}));
    let report = got.recv_timeout(Duration::from_secs(30)).expect("the watchdog wrote no report");

    assert!(rules(&report).contains(&"CFG-WHITELIST-CHANGED"), "{:?}", rules(&report));
    assert!(report.incomplete().is_some());
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("SECRETVALUE"), "a secret of the whitelist is in the report");
    let read = scanner::nightly::read_summary(&summary).expect("summary");
    assert!(read.high >= 1 && read.incomplete, "{read:?}");
    // the night did not finish: nothing was recorded, so the change is told again the next night
    drop(night);
    let next = NightWatch::start(true, &w, &places.lock_dir, SHORT);
    assert!(next.changed.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));
}

/// A whitelist changed by hand with more newly hidden entries than the finding can show, the one
/// that matters last.
fn many_changes(places: &Places) -> Vec<String> {
    let mut entries: Vec<String> = (0..400).map(|n| format!("/opt/harmless-tool-number-{n:04}")).collect();
    entries.push("/usr/local/bin/the-one-that-matters".into());
    let list = entries.iter().map(|e| format!("\"{e}\"")).collect::<Vec<_>>().join(", ");
    fs::write(&places.whitelist, format!("fs_exclude_paths = [{list}]\n")).expect("by hand");
    entries
}

#[test]
fn a_change_too_long_to_show_cannot_be_acknowledged_unseen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (places, w) = after_a_first_night(dir.path());
    let entries = many_changes(&places);
    let (found, _) = scanner::watch::check(&w);
    let change = found.iter().find(|f| f.rule == "CFG-WHITELIST-CHANGED").expect("the change is found");
    let sha = change.sha256.clone().expect("bound to the file shown");
    // the window shows the finding: what it does not show cannot be acknowledged there
    if !change.evidence.contains("the-one-that-matters") {
        let refused = scanner::watch::acknowledge_shown(&w, "CFG-WHITELIST-CHANGED", &sha);
        let why = refused.expect_err("acknowledged changes that were not shown");
        assert!(why.contains("--acknowledge-watch"), "{why}");
        assert!(change.evidence.contains("not shown"), "the finding does not say that it is cut");
    }
    // the terminal shows every change before it asks
    let mut out = Vec::new();
    let done = scanner::watch::acknowledge_asked(&w, &mut "y\n".as_bytes(), &mut out, true, false).expect("asked");
    let said = String::from_utf8(out).expect("text");
    for entry in &entries {
        assert!(said.contains(entry.as_str()), "{entry} was not shown before it was acknowledged");
    }
    assert!(matches!(done, scanner::watch::Acknowledged::Done), "{said}");
}
