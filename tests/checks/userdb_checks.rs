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

#[test]
fn a_link_is_judged_unless_it_leads_to_a_judged_file_beside_it_and_the_cap_is_said() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "systemd");
    fs::create_dir_all(root.join("etc/userdb")).expect("mkdir");
    // a membership is its name: what the link leads to does not matter
    std::os::unix::fs::symlink("/dev/null", root.join("etc/userdb/anna:sudo.membership")).expect("link");
    // an account read from elsewhere
    write(root, "/opt/x/evil.json", r#"{"userName":"evil","uid":0}"#);
    std::os::unix::fs::symlink("/opt/x/evil.json", root.join("etc/userdb/evil.user")).expect("link");
    // systemd's own way: `UID.user` beside `NAME.user`, which is judged once
    write(root, "/etc/userdb/bo.user", r#"{"userName":"bo","uid":1001}"#);
    std::os::unix::fs::symlink("bo.user", root.join("etc/userdb/1001.user")).expect("link");
    assert_eq!(
        found(&scan(root)),
        [
            ("/etc/userdb/anna:sudo.membership".to_string(), Severity::High),
            ("/etc/userdb/bo.user".to_string(), Severity::Medium),
            ("/etc/userdb/evil.user".to_string(), Severity::High),
        ]
    );
    // more files than are read: said
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "systemd");
    for i in 0..501 {
        write(root, &format!("/run/userdb/u{i:03}:audio.membership"), "");
    }
    let json = serde_json::to_string(&scan(root)).expect("json");
    assert!(json.contains("/run/userdb stopped at its limit of 500"), "the cap is not said");
}

#[test]
fn a_membership_link_to_a_file_beside_it_is_judged_by_its_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "systemd");
    write(root, "/etc/userdb/x.user", r#"{"userName":"x","uid":1005}"#);
    std::os::unix::fs::symlink("x.user", root.join("etc/userdb/anna:sudo.membership")).expect("link");
    // a link with a name other than a number is no index of systemd's: judged
    std::os::unix::fs::symlink("x.user", root.join("etc/userdb/root.user")).expect("link");
    assert_eq!(
        found(&scan(root)),
        [
            ("/etc/userdb/anna:sudo.membership".to_string(), Severity::High),
            ("/etc/userdb/root.user".to_string(), Severity::Medium),
            ("/etc/userdb/x.user".to_string(), Severity::Medium),
        ]
    );
}
