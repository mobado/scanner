//! The nightly scan records verified apt upgrades in the automatic baseline. It must tell them
//! apart from unrequested changes, or an intrusion is recorded and looks normal from then on. So
//! nothing is recorded when the same scan found anything Critical or High, or when apt's sources,
//! keys or settings changed since the baseline (a source added by an intruder offers "upgrades"
//! that match dpkg's checksums).

use scanner::autobaseline::{may_take_in, refresh_upgraded_written};
use scanner::baseline::Baseline;
use scanner::finding::Finding;
use scanner::report::Report;
use scanner::Severity;
use std::path::Path;

const PROGRAM: &str = "/usr/bin/tool";
const SOURCES: &str = "/etc/apt/sources.list.d/debian.sources";

/// A nightly scan report: the current state, and which files apt verifiably upgraded.
fn report(program: &str, sources: &[(&str, &str)], upgraded: &[&str]) -> Report {
    let mut r = Report { scan_root: "/".into(), running_as_root: true, ..Report::default() };
    r.modules = vec!["persistence".into()];
    r.inventory.persistence_files.insert(PROGRAM.into(), program.into());
    for (path, hash) in sources {
        r.inventory.persistence_files.insert((*path).into(), (*hash).into());
    }
    r.upgraded_files = upgraded.iter().map(|s| s.to_string()).collect();
    r.finalize();
    r
}

fn baseline(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("baseline.json");
    Baseline::from_report(&report("old", &[(SOURCES, "s1")], &[])).save(&path).expect("save");
    path
}

fn program_in(path: &Path) -> String {
    Baseline::load(path).expect("load").persistence_files.get(PROGRAM).cloned().unwrap_or_default()
}

#[test]
fn a_verified_upgrade_is_taken_in_when_the_scan_is_clean_and_apt_unchanged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = baseline(dir.path());
    let refresh = refresh_upgraded_written(&report("new", &[(SOURCES, "s1")], &[PROGRAM]), &path).expect("refresh");
    assert_eq!((refresh.updated, refresh.held_back), (1, None));
    assert!(refresh.written.is_some());
    assert_eq!(program_in(&path), "new");
}

#[test]
fn nothing_is_taken_in_while_the_scan_finds_something_serious() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = baseline(dir.path());
    let mut nightly = report("new", &[(SOURCES, "s1")], &[PROGRAM]);
    nightly.findings.push(Finding::new(Severity::High, "net_proc", "NET-REVSHELL", "a shell talks to the internet"));
    nightly.finalize();
    let refresh = refresh_upgraded_written(&nightly, &path).expect("refresh");
    assert_eq!(refresh.updated, 0);
    assert!(refresh.written.is_none());
    assert!(refresh.held_back.expect("held back").contains("1 high"));
    assert_eq!(program_in(&path), "old", "the baseline is as it was");
}

#[test]
fn nothing_is_taken_in_after_apt_sources_or_keys_changed() {
    for (what, sources) in [
        ("a changed source", vec![(SOURCES, "s2")]),
        ("a new source", vec![(SOURCES, "s1"), ("/etc/apt/sources.list.d/extra.list", "x")]),
        ("a new key for every source", vec![(SOURCES, "s1"), ("/etc/apt/trusted.gpg.d/extra.gpg", "k")]),
        ("a removed source", vec![]),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = baseline(dir.path());
        let mut sources = sources;
        if sources.is_empty() {
            // the scan's apt files are only compared when it read some
            sources.push(("/etc/apt/apt.conf.d/99local", "c"));
        }
        let refresh = refresh_upgraded_written(&report("new", &sources, &[PROGRAM]), &path).expect("refresh");
        assert_eq!(refresh.updated, 0, "{what}");
        assert!(
            refresh.held_back.as_deref().unwrap_or("").contains("apt's software sources"),
            "{what}: {:?}",
            refresh.held_back
        );
        assert_eq!(program_in(&path), "old", "{what}");
    }
}

#[test]
fn an_apt_file_that_a_verified_upgrade_changed_is_no_reason_to_hold_back() {
    // a package that ships a settings file in /etc/apt and was upgraded by apt from a source
    let dir = tempfile::tempdir().expect("tempdir");
    let path = baseline(dir.path());
    let conf = "/etc/apt/apt.conf.d/20packagekit";
    let base = Baseline::load(&path).expect("load");
    let nightly = report("new", &[(SOURCES, "s1"), (conf, "p2")], &[PROGRAM, conf]);
    assert_eq!(may_take_in(&nightly, &base), Ok(()));
    assert_eq!(refresh_upgraded_written(&nightly, &path).expect("refresh").updated, 2);
}

#[test]
fn a_removed_package_is_not_dropped_from_the_baseline_while_the_scan_finds_something_serious() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    let mut first = report("old", &[(SOURCES, "s1")], &[]);
    first.inventory.installed_packages = Some(vec!["auditd 1:4.0.2-2 amd64".into(), "tool 1.0 amd64".into()]);
    Baseline::from_report(&first).save(&path).expect("save");
    let before = std::fs::read(&path).expect("read");
    // auditd is gone, nothing was upgraded, and the scan found something High
    let mut nightly = report("old", &[(SOURCES, "s1")], &[]);
    nightly.inventory.installed_packages = Some(vec!["tool 1.0 amd64".into()]);
    nightly.findings.push(Finding::new(Severity::High, "net_proc", "NET-REVSHELL", "a shell talks to the internet"));
    nightly.finalize();
    let refresh = refresh_upgraded_written(&nightly, &path).expect("refresh");
    assert!(refresh.written.is_none());
    assert!(refresh.held_back.expect("held back").contains("1 high"));
    assert_eq!(std::fs::read(&path).expect("read"), before, "the baseline is as it was");
    // a clean scan drops it
    nightly.findings.clear();
    nightly.finalize();
    let refresh = refresh_upgraded_written(&nightly, &path).expect("refresh");
    assert!(refresh.written.is_some() && refresh.held_back.is_none());
    let packages = Baseline::load(&path).expect("load").installed_packages.expect("packages");
    assert_eq!(packages, vec!["tool 1.0 amd64".to_string()]);
}

#[test]
fn a_unit_seen_to_be_switched_off_is_struck_out_by_a_clean_scan_only() {
    let link = "/etc/systemd/system/multi-user.target.wants/demo.service";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    let mut first = report("old", &[(SOURCES, "s1")], &[]);
    first.inventory.enabled_units = Some([(link.to_string(), "/usr/lib/systemd/system/demo.service".into())].into());
    Baseline::from_report(&first).save(&path).expect("save");
    let mut nightly = report("old", &[(SOURCES, "s1")], &[]);
    nightly.inventory.enabled_units = Some(Default::default());
    nightly.findings.push(
        Finding::new(Severity::Medium, "baseline", "BASE-UNIT-DISABLED", "switched off")
            .evidence(format!("{link}\n-> /usr/lib/systemd/system/demo.service"))
            .facts(scanner::finding::Facts {
                link: Some(link.into()),
                target: Some("/usr/lib/systemd/system/demo.service".into()),
                ..Default::default()
            }),
    );
    nightly.findings.push(Finding::new(Severity::High, "net_proc", "NET-REVSHELL", "a shell talks to the internet"));
    nightly.finalize();
    assert!(refresh_upgraded_written(&nightly, &path).expect("refresh").written.is_none());
    assert!(Baseline::load(&path).expect("load").enabled_units.expect("units").contains_key(link));
    nightly.findings.retain(|f| f.rule != "NET-REVSHELL");
    nightly.finalize();
    assert!(refresh_upgraded_written(&nightly, &path).expect("refresh").written.is_some());
    assert!(Baseline::load(&path).expect("load").enabled_units.expect("units").is_empty());
}
