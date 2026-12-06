//! CFG-WHITELIST-CHANGED and CFG-BASELINE-CHANGED: a change to the system whitelist or the automatic
//! baseline between two nightly runs is a High finding, and nothing in the whitelist (a disabled
//! rule, text in the evidence, an approval, a finding hidden by key) hides it.

use scanner::config::{Approval, Config};
use scanner::rules::can_be_hidden;
use scanner::watch::{check, record, while_running, Watched, BASELINE_CHANGED, WHITELIST_CHANGED};
use scanner::Severity;
use std::fs;
use std::path::Path;

/// The whitelist and baseline as a nightly run would read them now.
fn snap(w: &Watched) -> scanner::watch::Snapshot {
    check(w).1
}

fn watched(dir: &Path) -> Watched {
    Watched {
        whitelist: dir.join("etc/scanner/whitelist.toml"),
        whitelist_copy: dir.join("var/lib/scanner/whitelist-last-night.toml"),
        baseline: dir.join("var/lib/scanner/baseline.json"),
        baseline_record: dir.join("var/lib/scanner/baseline-last-night.sha256"),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, text).expect("write");
}

#[test]
fn nothing_is_found_the_first_night_or_when_nothing_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, &Config::default().to_toml().expect("toml"));
    write(&w.baseline, "{}");
    assert!(check(&w).0.is_empty(), "no earlier night to compare with");
    record(&w, &snap(&w), None).expect("record");
    assert!(check(&w).0.is_empty());
}

#[test]
fn a_changed_whitelist_is_high_and_lists_what_is_hidden_now() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, &Config::default().to_toml().expect("toml"));
    record(&w, &snap(&w), None).expect("record");
    let hiding = Config {
        ignore_rules: vec!["NET-REVSHELL".into()],
        allowed_listen_processes: [Config::default().allowed_listen_processes, vec!["backdoor".into()]].concat(),
        approved_findings: vec![Approval {
            rule: "PERS-CRON".into(),
            title: "a cron job".into(),
            ..Approval::default()
        }],
        ..Config::default()
    };
    write(&w.whitelist, &hiding.to_toml().expect("toml"));
    let found = check(&w).0;
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!((f.rule.as_str(), f.severity), (WHITELIST_CHANGED, Severity::High));
    for hidden in [
        "hidden now: ignore_rules: NET-REVSHELL",
        "hidden now: allowed_listen_processes: backdoor",
        "hidden now: approved_findings: PERS-CRON · a cron job",
    ] {
        assert!(f.evidence.contains(hidden), "{hidden}: {}", f.evidence);
    }
    assert!(f.title.contains("3 newly hidden"), "{}", f.title);
    // recorded once: the next night compares with this
    record(&w, &snap(&w), None).expect("record");
    assert!(check(&w).0.is_empty());
    // a whitelist that was removed is a change too
    fs::remove_file(&w.whitelist).expect("remove");
    assert_eq!(check(&w).0.len(), 1);
}

#[test]
fn a_baseline_changed_outside_the_nightly_run_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.baseline, "{\"suid\": []}");
    record(&w, &snap(&w), None).expect("record");
    write(&w.baseline, "{\"suid\": [\"/tmp/.x/backdoor\"]}");
    let found = check(&w).0;
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].rule.as_str(), found[0].severity), (BASELINE_CHANGED, Severity::High));
    // removed counts as changed too
    fs::remove_file(&w.baseline).expect("remove");
    assert_eq!(check(&w).0[0].rule, BASELINE_CHANGED);
}

#[test]
fn nothing_in_the_whitelist_hides_them_and_they_cannot_be_approved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, "");
    write(&w.baseline, "{}");
    record(&w, &snap(&w), None).expect("record");
    write(&w.whitelist, "ignore_rules = [\"CFG-WHITELIST-CHANGED\"]\n");
    write(&w.baseline, "{\"changed\": true}");
    let found = check(&w).0;
    assert_eq!(found.len(), 2);
    for f in &found {
        assert!(!can_be_hidden(&f.rule));
        let mut cfg = Config {
            ignore_rules: vec![WHITELIST_CHANGED.into(), BASELINE_CHANGED.into()],
            ignore_evidence_containing: vec!["SHA-256".into(), "hidden now".into(), "whitelist".into()],
            ignore_findings: vec![Config::finding_key(f)],
            ..Config::default()
        };
        // an approval cannot be made, and one written by hand has no effect
        cfg.approve(f);
        assert!(cfg.approved_findings.is_empty(), "{}", f.rule);
        cfg.approved_findings.push(Approval {
            rule: f.rule.clone(),
            title: f.title.clone(),
            severity: Some(Severity::Critical),
            subjects: f.subjects.clone(),
        });
        let mut judged = f.clone();
        assert!(!cfg.suppresses(f), "{}", f.rule);
        assert!(cfg.judge(&mut judged), "{} was hidden", f.rule);
        assert_eq!(judged.severity, Severity::High, "{} was lowered", f.rule);
    }
}

#[test]
fn a_change_made_while_the_nightly_scan_runs_is_reported_now_and_next_night() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, "");
    write(&w.baseline, "{}");
    record(&w, &snap(&w), None).expect("first night");

    // the nightly run reads both before its scan ...
    let (before, snapshot) = check(&w);
    assert!(before.is_empty());
    // ... and while it scans, something hides a rule and rewrites the baseline
    write(&w.whitelist, "ignore_rules = [\"NET-REVSHELL\"]\n");
    write(&w.baseline, "{\"known\": [\"/tmp/.x/backdoor\"]}");
    let during = while_running(&w, &snapshot, None);
    let rules: Vec<&str> = during.iter().map(|f| f.rule.as_str()).collect();
    assert_eq!(rules, [WHITELIST_CHANGED, BASELINE_CHANGED]);
    assert!(during[0].title.contains("while the nightly scan ran"), "{}", during[0].title);
    assert!(during[0].evidence.contains("hidden now: ignore_rules: NET-REVSHELL"), "{}", during[0].evidence);

    // what is stored is what was read before the scan, so the next night reports the change too
    record(&w, &snapshot, None).expect("record");
    let next: Vec<String> = check(&w).0.into_iter().map(|f| f.rule).collect();
    assert_eq!(next, [WHITELIST_CHANGED, BASELINE_CHANGED]);
}

#[test]
fn what_the_nightly_scan_writes_to_the_baseline_itself_is_no_change() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.baseline, "{}");
    record(&w, &snap(&w), None).expect("first night");
    let (_, snapshot) = check(&w);
    // the run records verified apt upgrades in the baseline: what it wrote is known
    let written_text = "{\"upgraded\": true}";
    write(&w.baseline, written_text);
    let written = format!("{:x}", Sha256::digest(written_text.as_bytes()));
    assert!(while_running(&w, &snapshot, Some(&written)).is_empty());
    record(&w, &snapshot, Some(&written)).expect("record");
    assert!(check(&w).0.is_empty(), "the next night compares with what the run wrote");
    // but something that overwrites it after the run is noticed
    write(&w.baseline, "{\"upgraded\": true, \"more\": 1}");
    assert_eq!(check(&w).0[0].rule, BASELINE_CHANGED);
}

/// Only the nightly scan may write the automatic baseline: every other scan (the window, the helper,
/// `sudo scanner`) at most compares with it. Otherwise an ordinary scan after an update would
/// rewrite it, and the next night would report CFG-BASELINE-CHANGED.
#[test]
fn only_the_nightly_scan_keeps_the_automatic_baseline() {
    let main = fs::read_to_string("src/main.rs").expect("main");
    assert!(
        main.contains("} else if nightly_on_this_system {\n        scanner::scan::Upkeep::Keep"),
        "the nightly run keeps it"
    );
    let mut sources: Vec<std::path::PathBuf> =
        ["src/main.rs", "src/helper.rs", "src/nightly.rs"].iter().map(std::path::PathBuf::from).collect();
    sources.extend(fs::read_dir("src/gui").expect("src/gui").map(|e| e.expect("entry").path()));
    let keeps: usize =
        sources.iter().map(|f| fs::read_to_string(f).expect("source").matches("Upkeep::Keep").count()).sum();
    assert_eq!(keeps, 1, "Upkeep::Keep is used once, by the nightly run");
    // and Baseline::save returns what it wrote, so the nightly run can recognise its own write
    let base = scanner::baseline::Baseline::from_report(&scanner::report::Report::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("b.json");
    let digest = base.save(&path).expect("save");
    use sha2::{Digest, Sha256};
    assert_eq!(digest, format!("{:x}", Sha256::digest(fs::read(&path).expect("read"))));
}

#[test]
fn a_broad_change_is_marked_as_one_and_told_with_the_day_it_was_made() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, &Config::default().to_toml().expect("toml"));
    record(&w, &snap(&w), None).expect("record");
    // a rule that can find something Critical turned off, one that cannot, and a program trusted
    let broad = Config {
        ignore_rules: vec!["NET-REVSHELL".into(), "INT-CLOCK".into()],
        allowed_listen_processes: [Config::default().allowed_listen_processes, vec!["python3".into()]].concat(),
        ..Config::default()
    };
    write(&w.whitelist, &broad.to_toml().expect("toml"));
    let found = check(&w).0;
    assert_eq!(found.len(), 1);
    let finding = &found[0];
    assert!(finding.title.contains("some of it for every future finding"), "{}", finding.title);
    let evidence = &finding.evidence;
    assert!(evidence.contains("was last changed at 20"), "when: {evidence}");
    assert!(
        evidence.contains("hidden now: ignore_rules: NET-REVSHELL  (a rule that can find something High or Critical"),
        "{evidence}"
    );
    assert!(
        evidence.contains("hidden now: ignore_rules: INT-CLOCK  (every finding of this rule is hidden from now on)"),
        "{evidence}"
    );
    assert!(
        evidence.contains("hidden now: allowed_listen_processes: python3  (every listening port of this program"),
        "{evidence}"
    );
    assert_eq!(finding.severity, Severity::High);
    // one finding hidden at a time is not marked as broad
    let one = Config {
        approved_findings: vec![Approval {
            rule: "PERS-CRON-CMD".into(),
            title: "a cron job".into(),
            ..Approval::default()
        }],
        ..Config::default()
    };
    write(&w.whitelist, &one.to_toml().expect("toml"));
    assert!(!check(&w).0[0].title.contains("every future finding"));
}
