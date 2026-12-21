//! "The package was upgraded after the baseline" says nothing about who set a SUID bit or switched a
//! service on: an upgrade explains either only when the file or the link was changed while apt ran.

use md5::{Digest, Md5};
use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

/// An apt run that was over long before the files of the test were made.
const LONG_AGO: &str = "2026-06-01  10:00:05";
/// An apt run that is still going on.
const NOW: &str = "2099-01-01  00:00:00";

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5_of(data: &str) -> String {
    Md5::digest(data.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn mode(root: &Path, abs: &str, mode: u32) {
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The package `name`, shipping `file` with `content`, upgraded by an apt run that ended at `ended`.
fn upgraded(root: &Path, name: &str, file: &str, content: &str, ended: &str) {
    write(root, &format!("/var/lib/dpkg/info/{name}.list"), &format!("{file}\n"));
    write(root, &format!("/var/lib/dpkg/info/{name}.md5sums"), &format!("{}  {}\n", md5_of(content), &file[1..]));
    write(root, "/var/log/dpkg.log", &format!("2026-06-01 10:00:00 upgrade {name}:amd64 1 2\n"));
    write(
        root,
        "/var/log/apt/history.log",
        &format!(
            "Start-Date: 2026-06-01  10:00:00\nCommandline: apt-get upgrade\nUpgrade: {name}:amd64 (1, 2)\nEnd-Date: {ended}\n"
        ),
    );
}

/// Scan, make a baseline dated before the apt run, change the system, and scan against it.
fn compare(module: ModuleId, before: impl Fn(&Path), after: impl Fn(&Path)) -> (Report, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    before(&root);
    let sys = SysRoot::new(&root);
    let opts = ScanOptions { modules: vec![module], ..ScanOptions::default() };
    let mut first = run_scan(&sys, &Config::default(), &opts, &|_| {});
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    after(&root);
    let opts = ScanOptions { baseline_compare: Some(base), ..opts };
    (run_scan(&sys, &Config::default(), &opts, &|_| {}), dir)
}

const CP: &str = "/usr/bin/cp";

fn suid_bit(ended: &str) -> Report {
    compare(
        ModuleId::FsPerms,
        |root| {
            write(root, CP, "cp");
            mode(root, CP, 0o755);
        },
        |root| {
            upgraded(root, "coreutils", CP, "cp", ended);
            mode(root, CP, 0o4755);
        },
    )
    .0
}

#[test]
fn a_suid_bit_set_long_after_the_upgrade_is_critical() {
    let report = suid_bit(LONG_AGO);
    let f = report.findings.iter().find(|f| f.rule == "BASE-SUID-NEW").expect("finding");
    assert_eq!(f.severity, Severity::Critical, "{}", f.description);
    assert!(!report.upgraded_files.iter().any(|p| p == CP), "not taken into the baseline");
}

#[test]
fn a_suid_bit_set_while_apt_ran_is_low() {
    let report = suid_bit(NOW);
    let f = report.findings.iter().find(|f| f.rule == "BASE-SUID-NEW").expect("finding");
    assert_eq!(f.severity, Severity::Low, "{}", f.description);
    assert!(report.upgraded_files.iter().any(|p| p == CP), "{:?}", report.upgraded_files);
}

const LINK: &str = "/etc/systemd/system/multi-user.target.wants/demo.service";
const UNIT: &str = "/usr/lib/systemd/system/demo.service";
const TEXT: &str = "[Service]\nExecStart=/usr/bin/true\n";

fn service(ended: &str) -> Report {
    compare(
        ModuleId::Persistence,
        |root| write(root, UNIT, TEXT),
        |root| {
            upgraded(root, "demo", UNIT, TEXT, ended);
            let link = root.join(&LINK[1..]);
            fs::create_dir_all(link.parent().expect("parent")).expect("mkdir");
            symlink(UNIT, link).expect("link");
        },
    )
    .0
}

#[test]
fn a_service_switched_on_long_after_the_upgrade_is_reported() {
    let report = service(LONG_AGO);
    assert!(
        report.findings.iter().any(|f| f.rule == "BASE-UNIT-ENABLED" && f.evidence.contains(LINK)),
        "{:?}",
        report.findings.iter().map(|f| &f.rule).collect::<Vec<_>>()
    );
    assert!(!report.upgraded_files.iter().any(|p| p == LINK), "not taken into the baseline");
}

#[test]
fn a_service_switched_on_while_apt_ran_is_explained() {
    let report = service(NOW);
    assert!(!report.findings.iter().any(|f| f.rule == "BASE-UNIT-ENABLED"));
    assert!(report.upgraded_files.iter().any(|p| p == LINK), "{:?}", report.upgraded_files);
}
