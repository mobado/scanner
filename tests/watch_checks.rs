//! CFG-WHITELIST-CHANGED and CFG-BASELINE-CHANGED: a change to the system whitelist or the
//! automatic baseline between two nightly runs is a High finding, and nothing in the whitelist
//! (a rule switched off, text in the evidence, an approval, a finding hidden by name) hides it.

use scanner::config::{can_be_hidden, Approval, Config};
use scanner::watch::{check, record, Watched, BASELINE_CHANGED, WHITELIST_CHANGED};
use scanner::Severity;
use std::fs;
use std::path::Path;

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
    assert!(check(&w).is_empty(), "no earlier night to compare with");
    record(&w).expect("record");
    assert!(check(&w).is_empty());
}

#[test]
fn a_changed_whitelist_is_high_and_lists_what_is_hidden_now() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, &Config::default().to_toml().expect("toml"));
    record(&w).expect("record");
    let hiding = Config {
        ignore_rules: vec!["NET-REVSHELL".into()],
        allowed_listen_processes: [Config::default().allowed_listen_processes, vec!["backdoor".into()]].concat(),
        approved_findings: vec![Approval { rule: "PERS-CRON".into(), title: "a cron job".into(), ..Approval::default() }],
        ..Config::default()
    };
    write(&w.whitelist, &hiding.to_toml().expect("toml"));
    let found = check(&w);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!((f.rule.as_str(), f.severity), (WHITELIST_CHANGED, Severity::High));
    for hidden in ["hidden now: ignore_rules: NET-REVSHELL", "hidden now: allowed_listen_processes: backdoor", "hidden now: approved_findings: PERS-CRON · a cron job"] {
        assert!(f.evidence.contains(hidden), "{hidden}: {}", f.evidence);
    }
    assert!(f.title.contains("3 newly hidden"), "{}", f.title);
    // seen once: the next night compares with this one
    record(&w).expect("record");
    assert!(check(&w).is_empty());
    // a whitelist that was removed is a change too
    fs::remove_file(&w.whitelist).expect("remove");
    assert_eq!(check(&w).len(), 1);
}

#[test]
fn a_baseline_changed_outside_the_nightly_run_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.baseline, "{\"suid\": []}");
    record(&w).expect("record");
    write(&w.baseline, "{\"suid\": [\"/tmp/.x/backdoor\"]}");
    let found = check(&w);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].rule.as_str(), found[0].severity), (BASELINE_CHANGED, Severity::High));
    // removed is changed too
    fs::remove_file(&w.baseline).expect("remove");
    assert_eq!(check(&w)[0].rule, BASELINE_CHANGED);
}

#[test]
fn nothing_in_the_whitelist_hides_them_and_they_cannot_be_approved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    write(&w.whitelist, "");
    write(&w.baseline, "{}");
    record(&w).expect("record");
    write(&w.whitelist, "ignore_rules = [\"CFG-WHITELIST-CHANGED\"]\n");
    write(&w.baseline, "{\"changed\": true}");
    let found = check(&w);
    assert_eq!(found.len(), 2);
    for f in &found {
        assert!(!can_be_hidden(&f.rule));
        let mut cfg = Config {
            ignore_rules: vec![WHITELIST_CHANGED.into(), BASELINE_CHANGED.into()],
            ignore_evidence_containing: vec!["SHA-256".into(), "hidden now".into(), "whitelist".into()],
            ignore_findings: vec![Config::finding_key(f)],
            ..Config::default()
        };
        // an approval cannot be made, and one written by hand does nothing
        cfg.approve(f);
        assert!(cfg.approved_findings.is_empty(), "{}", f.rule);
        cfg.approved_findings.push(Approval { rule: f.rule.clone(), title: f.title.clone(), severity: Some(Severity::Critical), subjects: f.subjects.clone() });
        let mut judged = f.clone();
        assert!(!cfg.suppresses(f), "{}", f.rule);
        assert!(cfg.judge(&mut judged), "{} was hidden", f.rule);
        assert_eq!(judged.severity, Severity::High, "{} was lowered", f.rule);
    }
}
