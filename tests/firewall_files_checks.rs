//! ufw's files are the firewall's business, not "persistence": switching ufw on or adding a rule
//! that closes something is no High finding. Made-up files in a temporary folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn ufw_files_are_not_recorded_as_persistence_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in ["ufw.conf", "user.rules", "user6.rules", "before.rules", "after.rules"] {
        write(dir.path(), &format!("/etc/ufw/{name}"), "ENABLED=yes\n");
    }
    write(dir.path(), "/etc/cron.d/job", "0 * * * * root /usr/bin/true\n");
    let report = scan(dir.path());
    assert!(
        !report.inventory.persistence_files.keys().any(|p| p.starts_with("/etc/ufw/")),
        "{:?}",
        report.inventory.persistence_files.keys()
    );
    assert!(report.inventory.persistence_files.contains_key("/etc/cron.d/job"), "other files still are");
}

#[test]
fn switching_ufw_on_is_not_a_persistence_change_not_even_against_an_old_baseline() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/cron.d/job", "0 * * * * root /usr/bin/true\n");
    let before = scan(dir.path());
    // a baseline from an older version holds ufw's files as persistence files
    let mut base = scanner::baseline::Baseline::from_report(&before);
    base.persistence_files.insert("/etc/ufw/ufw.conf".into(), "sha-old".into());
    base.persistence_files.insert("/etc/ufw/user.rules".into(), "sha-old".into());
    write(dir.path(), "/etc/ufw/ufw.conf", "ENABLED=yes\n");
    write(dir.path(), "/etc/ufw/user.rules", "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n");
    let now = scan(dir.path());
    let (findings, _) = scanner::baseline::compare(&base, &now.inventory, &["persistence".to_string()]);
    let ufw: Vec<_> =
        findings.iter().filter(|f| f.path.as_deref().is_some_and(|p| p.starts_with("/etc/ufw/"))).collect();
    assert!(ufw.is_empty(), "{:?}", ufw.iter().map(|f| (&f.rule, &f.title)).collect::<Vec<_>>());
    assert!(
        !findings.iter().any(|f| f.rule == "BASE-PERSIST-CHANGED" || f.rule == "BASE-PERSIST-NEW"),
        "{:?}",
        findings.iter().map(|f| &f.rule).collect::<Vec<_>>()
    );
}

#[test]
fn a_file_that_does_start_something_is_still_a_persistence_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/cron.d/job", "0 * * * * root /usr/bin/true\n");
    let base = scanner::baseline::Baseline::from_report(&scan(dir.path()));
    write(dir.path(), "/etc/cron.d/job", "0 * * * * root /usr/bin/false\n");
    let now = scan(dir.path());
    let (findings, _) = scanner::baseline::compare(&base, &now.inventory, &["persistence".to_string()]);
    assert!(
        findings.iter().any(|f| f.rule == "BASE-PERSIST-CHANGED"),
        "{:?}",
        findings.iter().map(|f| &f.rule).collect::<Vec<_>>()
    );
}
