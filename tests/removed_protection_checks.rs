//! Protection that is gone is reported: a package that the baseline recorded and that is no longer
//! installed (BASE-PACKAGE-REMOVED), and a unit that was switched on and is not any more
//! (BASE-UNIT-DISABLED). Info when apt explains it, Medium otherwise, High for what protects the
//! system; an ordinary removal with apt is never High.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

/// An apt run that is still going on, and one that was over long before the test began.
const NOW: &str = "2099-01-01  00:00:00";
const LONG_AGO: &str = "2026-06-01  10:00:05";

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn status(root: &Path, packages: &[&str]) {
    let text: String = packages
        .iter()
        .map(|p| format!("Package: {p}\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n"))
        .collect();
    write(root, "/var/lib/dpkg/status", &text);
}

fn apt_removed(root: &Path, removed: &[&str], ended: &str) {
    let list = removed.iter().map(|p| format!("{p}:amd64 (1.0)")).collect::<Vec<_>>().join(", ");
    write(
        root,
        "/var/log/apt/history.log",
        &format!(
            "Start-Date: 2026-06-01  10:00:00\nCommandline: apt-get remove x\nRemove: {list}\nEnd-Date: {ended}\n"
        ),
    );
}

/// Scan, make a baseline dated before the apt run, change the system, and scan against it.
fn compare(before: impl Fn(&Path), after: impl Fn(&Path)) -> Report {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    before(&root);
    let sys = SysRoot::new(&root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let mut first = run_scan(&sys, &Config::default(), &opts, &|_| {});
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    after(&root);
    let opts = ScanOptions { baseline_compare: Some(base), ..opts };
    run_scan(&sys, &Config::default(), &opts, &|_| {})
}

fn removed(report: &Report) -> Vec<(Severity, String)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "BASE-PACKAGE-REMOVED")
        .map(|f| (f.severity, f.evidence.lines().next().unwrap_or("").to_string()))
        .collect()
}

#[test]
fn a_package_removed_without_apt_is_medium_and_a_protecting_one_high() {
    let report = compare(|root| status(root, &["base-files", "tool", "auditd"]), |root| status(root, &["base-files"]));
    let mut found = removed(&report);
    found.sort();
    assert_eq!(found, vec![(Severity::Medium, "tool".into()), (Severity::High, "auditd".into())]);
}

#[test]
fn a_package_removed_with_apt_is_info_and_never_high() {
    let report = compare(
        |root| status(root, &["base-files", "tool", "other", "auditd"]),
        |root| {
            status(root, &["base-files"]);
            apt_removed(root, &["tool", "other", "auditd"], NOW);
        },
    );
    let found = removed(&report);
    assert!(!found.iter().any(|(s, _)| *s >= Severity::High), "{found:?}");
    // the ordinary ones in one Info finding, the protecting one on its own
    assert!(found.contains(&(Severity::Medium, "auditd".into())), "{found:?}");
    let info = report.findings.iter().find(|f| f.rule == "BASE-PACKAGE-REMOVED" && f.severity == Severity::Info);
    let info = info.expect("one Info finding");
    assert!(info.title.starts_with("2 package(s)"), "{}", info.title);
    assert_eq!(info.evidence, "other\ntool");
}

#[test]
fn a_removal_before_the_baseline_explains_nothing() {
    let report = compare(
        |root| status(root, &["base-files", "tool"]),
        |root| {
            status(root, &["base-files"]);
            write(
                root,
                "/var/log/apt/history.log",
                "Start-Date: 2025-06-01  10:00:00\nCommandline: apt-get remove tool\nRemove: tool:amd64 (1.0)\nEnd-Date: 2025-06-01  10:00:05\n",
            );
        },
    );
    assert_eq!(removed(&report), vec![(Severity::Medium, "tool".into())]);
}

const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";

fn link(root: &Path, unit: &str) {
    let path = root.join(&WANTS[1..]).join(unit);
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    symlink(format!("/usr/lib/systemd/system/{unit}"), path).expect("link");
}

fn unit(root: &Path, unit: &str) {
    write(
        root,
        &format!("/usr/lib/systemd/system/{unit}"),
        "[Service]\nExecStart=/usr/bin/true\n[Install]\nWantedBy=multi-user.target\n",
    );
}

fn disabled(report: &Report) -> Vec<(Severity, String)> {
    let mut found: Vec<(Severity, String)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "BASE-UNIT-DISABLED")
        .map(|f| (f.severity, f.evidence.lines().next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string()))
        .collect();
    found.sort();
    found
}

#[test]
fn a_unit_switched_off_by_hand_is_medium_and_a_protecting_one_high() {
    let report = compare(
        |root| {
            for name in ["demo.service", "auditd.service", "kept.service"] {
                unit(root, name);
                link(root, name);
            }
        },
        |root| {
            fs::remove_file(root.join(&WANTS[1..]).join("demo.service")).expect("rm");
            fs::remove_file(root.join(&WANTS[1..]).join("auditd.service")).expect("rm");
        },
    );
    assert_eq!(
        disabled(&report),
        vec![(Severity::Medium, "demo.service".into()), (Severity::High, "auditd.service".into())]
    );
}

#[test]
fn a_unit_that_went_with_its_package_while_apt_ran_is_info_and_never_high() {
    let gone = |ended: &'static str| {
        compare(
            |root| {
                for name in ["demo.service", "auditd.service"] {
                    unit(root, name);
                    link(root, name);
                }
            },
            move |root| {
                for name in ["demo.service", "auditd.service"] {
                    fs::remove_file(root.join(&WANTS[1..]).join(name)).expect("rm");
                    fs::remove_file(root.join("usr/lib/systemd/system").join(name)).expect("rm");
                }
                apt_removed(root, &["demo", "auditd"], ended);
            },
        )
    };
    assert_eq!(
        disabled(&gone(NOW)),
        vec![(Severity::Info, "demo.service".into()), (Severity::Medium, "auditd.service".into())]
    );
    // the folder was changed long after that apt run: nothing explains it
    assert_eq!(
        disabled(&gone(LONG_AGO)),
        vec![(Severity::Medium, "demo.service".into()), (Severity::High, "auditd.service".into())]
    );
}
