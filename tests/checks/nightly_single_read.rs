//! The nightly run reads the whitelist and the baseline once: what it judges by is what it records
//! for the next night, also when a file is swapped in between. Made-up files in a temporary folder.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::watch::{check, config_from_snapshot, digest, Watched};
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;

fn watched(dir: &Path) -> Watched {
    fs::create_dir_all(dir.join("state")).expect("mkdir");
    Watched {
        whitelist: dir.join("whitelist.toml"),
        whitelist_copy: dir.join("state/whitelist-last-night.toml"),
        baseline: dir.join("state/baseline.json"),
        baseline_record: dir.join("state/baseline-last-night.sha256"),
        guard: |_| None,
    }
}

#[test]
fn the_whitelist_the_scan_uses_is_the_text_the_watch_hashed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    fs::write(&w.whitelist, "ignore_rules = [\"INT-CLOCK\"]\n").expect("write");
    let (_, snapshot) = check(&w);
    // swapped after the watch read it, before a second reading would have happened
    fs::write(&w.whitelist, "ignore_rules = [\"NET-REVSHELL\", \"PROC-DELETED\"]\n").expect("swap");
    let (cfg, _) = config_from_snapshot(&w, &snapshot, Some(&w.whitelist)).expect("used").expect("parsed");
    assert_eq!(cfg.ignore_rules, vec!["INT-CLOCK".to_string()], "the text that was hashed, not the file now");
    // the watch will report the swap next night: what was hashed differs from the file now
    assert_ne!(scanner::watch::text_digest(snapshot.whitelist.as_deref().expect("text")), digest(&w.whitelist));
}

#[test]
fn another_whitelist_or_none_at_all_is_loaded_as_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    let (_, none) = check(&w);
    assert!(config_from_snapshot(&w, &none, Some(&w.whitelist)).is_none(), "no text was read");
    fs::write(&w.whitelist, "ignore_rules = []\n").expect("write");
    let (_, snapshot) = check(&w);
    assert!(config_from_snapshot(&w, &snapshot, Some(&dir.path().join("other.toml"))).is_none());
    assert!(config_from_snapshot(&w, &snapshot, None).is_none());
}

#[test]
fn the_text_gives_the_same_whitelist_as_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("whitelist.toml");
    fs::write(&path, "ignore_rules = [\"INT-CLOCK\"]\nmisspelt_key = 1\n").expect("write");
    let from_file = Config::load_checked(&path).expect("file");
    let from_text = Config::from_text(&path, &fs::read_to_string(&path).expect("read")).expect("text");
    assert_eq!(from_file.0.ignore_rules, from_text.0.ignore_rules);
    assert_eq!(from_file.1, from_text.1);
    assert!(from_text.1.iter().any(|w| w.contains("misspelt_key")));
}

fn scan_with(root: &Path, baseline: &Path, sha: Option<String>) -> scanner::report::Report {
    let opts = ScanOptions {
        modules: vec![ModuleId::Persistence],
        baseline_compare: Some(baseline.to_path_buf()),
        baseline_sha256: sha,
        ..ScanOptions::default()
    };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_baseline_that_is_another_file_than_the_watch_read_is_not_compared_with() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("mkdir");
    let path = dir.path().join("baseline.json");
    let report = scan_with(&root, &path, None);
    Baseline::from_report(&report).save(&path).expect("save");
    let read_by_the_watch = digest(&path);
    // as it was read: compared
    assert!(scan_with(&root, &path, Some(read_by_the_watch.clone())).baseline_compared.is_some());
    // swapped for another baseline after the watch read it: not used, and the report says why
    let mut other = Baseline::from_report(&report);
    other.hostname = "swapped".into();
    other.save(&path).expect("swap");
    let report = scan_with(&root, &path, Some(read_by_the_watch));
    assert!(report.baseline_compared.is_none());
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("not the file the nightly watch read") && n.contains("CFG-BASELINE-CHANGED")),
        "{:?}",
        report.notes
    );
    // a scan that is not the nightly run names no hash and compares as before
    assert!(scan_with(&root, &path, None).baseline_compared.is_some());
}

#[test]
fn a_whitelist_the_watch_could_not_read_is_not_read_a_second_time() {
    use scanner::watch::snapshot_unreadable;
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    // not there at all: loaded as before (no whitelist, the defaults)
    let (_, none) = check(&w);
    assert!(!snapshot_unreadable(&w, &none, Some(&w.whitelist)));
    // there, but the watch cannot read it (a folder in its place)
    fs::create_dir(&w.whitelist).expect("mkdir");
    let (_, unread) = check(&w);
    assert!(unread.whitelist.is_none());
    assert!(snapshot_unreadable(&w, &unread, Some(&w.whitelist)));
    // another whitelist than the watched one is not the watch's business
    assert!(!snapshot_unreadable(&w, &unread, Some(&dir.path().join("other.toml"))));
    // one that was read is used
    fs::remove_dir(&w.whitelist).expect("rmdir");
    fs::write(&w.whitelist, "ignore_rules = []\n").expect("write");
    let (_, read) = check(&w);
    assert!(!snapshot_unreadable(&w, &read, Some(&w.whitelist)));
}
