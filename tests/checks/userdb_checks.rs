//! Accounts, groups and memberships that systemd's userdb drop-in folders add beside `/etc/passwd`
//! and `/etc/group` (read through `libnss-systemd` when `nsswitch.conf` asks `systemd`). Made-up
//! files in a temporary folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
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

/// (path, severity) of each PERS-USERDB finding.
fn found(report: &Report) -> Vec<(String, Severity)> {
    let mut out: Vec<(String, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-USERDB")
        .map(|f| (f.path.clone().unwrap_or_default(), f.severity))
        .collect();
    out.sort();
    out
}

fn computer(root: &Path, nss: &str) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/etc/group", "root:x:0:\nsudo:x:27:\nanna:x:1000:\n");
    write(root, "/etc/nsswitch.conf", &format!("passwd: files {nss}\ngroup: files {nss}\nshadow: files\n"));
}

#[test]
fn a_membership_of_sudo_through_userdb_is_high_where_nss_reads_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "systemd");
    assert_eq!(found(&scan(root)), []);
    write(root, "/etc/userdb/anna:sudo.membership", "");
    write(root, "/run/userdb/anna:audio.membership", "");
    write(root, "/usr/lib/userdb/evil.user", r#"{"userName":"evil","uid":0,"shell":"/bin/bash","memberOf":["sudo"]}"#);
    write(root, "/run/host/userdb/ops.group", r#"{"groupName":"docker","gid":998,"members":["anna"]}"#);
    let report = scan(root);
    assert_eq!(
        found(&report),
        [
            ("/etc/userdb/anna:sudo.membership".to_string(), Severity::High),
            ("/run/host/userdb/ops.group".to_string(), Severity::High),
            ("/run/userdb/anna:audio.membership".to_string(), Severity::Low),
            ("/usr/lib/userdb/evil.user".to_string(), Severity::High),
        ],
        "{:?}",
        report.findings.iter().filter(|f| f.rule == "PERS-USERDB").map(|f| &f.evidence).collect::<Vec<_>>()
    );
    // the files are recorded for the baseline, from this version on
    assert!(report.inventory.persistence_files.contains_key("/etc/userdb/anna:sudo.membership"));
    assert_eq!(scanner::baseline::newly_tracked_since("/etc/userdb/anna:sudo.membership"), Some("0.40.62"));
}

#[test]
fn without_systemd_in_nsswitch_the_files_change_nothing_and_are_low() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "");
    write(root, "/etc/userdb/anna:sudo.membership", "");
    write(root, "/etc/userdb/evil.user", r#"{"userName":"evil","uid":0}"#);
    assert_eq!(
        found(&scan(root)),
        [
            ("/etc/userdb/anna:sudo.membership".to_string(), Severity::Low),
            ("/etc/userdb/evil.user".to_string(), Severity::Low)
        ]
    );
}
