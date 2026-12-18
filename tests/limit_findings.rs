//! What a limit leaves out is a finding of the same rule with every path as a subject, or a gap
//! that names where: never a bare note that counts the rest away. Made-up data only.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::modules::Inventory;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str, mode: u32) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn base_for(modules: &[&str]) -> Baseline {
    let report = Report::default();
    let mut base = Baseline::from_report(&report);
    base.modules = modules.iter().map(|m| m.to_string()).collect();
    base
}

fn programs(count: usize, upx_from: usize) -> BTreeMap<String, String> {
    (0..count)
        .map(|i| {
            (
                format!("/home/anna/Downloads/p{i:03}"),
                if i >= upx_from { "ELF, packed with UPX".to_string() } else { "ELF".to_string() },
            )
        })
        .collect()
}

#[test]
fn the_programs_over_the_limit_are_one_finding_of_the_same_rule_with_every_path() {
    for extra in [0usize, 1, 5] {
        let mut base = base_for(&["fs_perms"]);
        base.home_programs = Some(BTreeMap::new());
        // the limit is 30; the last ones are packed, so they are High and sort first
        let inv = Inventory { home_programs: Some(programs(30 + extra, 25)), ..Default::default() };
        let (findings, notes) = scanner::baseline::compare(&base, &inv, &["fs_perms".to_string()]);
        let new: Vec<_> = findings.iter().filter(|f| f.rule == "BASE-HOME-PROGRAM-NEW").collect();
        assert!(!notes.iter().any(|n| n.contains("more new or changed")), "{notes:?}");
        if extra == 0 {
            assert_eq!(new.len(), 30);
            continue;
        }
        assert_eq!(new.len(), 31, "30 one by one and one for the rest");
        let rest = new.iter().find(|f| f.title.contains("not listed one by one")).expect("rest finding");
        assert_eq!(rest.subjects.len(), extra);
        // every program is a subject of some finding: none vanished
        for i in 0..30 + extra {
            assert!(new.iter().any(|f| f.subjects.iter().any(|s| s.contains(&format!("p{i:03}")))), "p{i:03}");
        }
        // the packed ones come first, so what is left out is the plain kind
        assert_eq!(rest.severity, scanner::Severity::Medium);
    }
    // more packed programs than the limit: the rest is High
    let mut base = base_for(&["fs_perms"]);
    base.home_programs = Some(BTreeMap::new());
    let inv = Inventory { home_programs: Some(programs(35, 0)), ..Default::default() };
    let (findings, _) = scanner::baseline::compare(&base, &inv, &["fs_perms".to_string()]);
    let rest = findings.iter().find(|f| f.title.contains("not listed one by one")).expect("rest");
    assert_eq!((rest.severity, rest.subjects.len()), (scanner::Severity::High, 5));
}

#[test]
fn the_files_in_usr_local_over_the_limit_are_one_finding_too() {
    let mut base = base_for(&["persistence"]);
    base.local_programs = Some(BTreeMap::new());
    let inv = Inventory {
        local_programs: Some((0..31).map(|i| (format!("/usr/local/bin/t{i:02}"), "ELF".to_string())).collect()),
        ..Default::default()
    };
    let (findings, _) = scanner::baseline::compare(&base, &inv, &["persistence".to_string()]);
    let new: Vec<_> = findings.iter().filter(|f| f.rule == "BASE-LOCAL-PROGRAM-NEW").collect();
    assert_eq!(new.len(), 31);
    assert_eq!(new.iter().map(|f| f.subjects.len()).max(), Some(1));
    assert!(new.iter().any(|f| f.title.contains("not listed one by one")));
}

#[test]
fn world_writable_files_over_the_limit_are_one_finding_with_every_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for i in 0..52 {
        write(root, &format!("/etc/odd/f{i:02}"), "x", 0o666);
    }
    let report = run_scan(
        &SysRoot::new(root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() },
        &|_| {},
    );
    let ww: Vec<_> = report.findings.iter().filter(|f| f.rule == "FS-WORLD-WRITABLE").collect();
    let rest = ww.iter().find(|f| f.title.contains("not listed one by one")).expect("rest finding");
    assert_eq!(rest.subjects.len(), 2, "{:?}", rest.subjects);
    assert_eq!(rest.severity, scanner::Severity::High);
    assert_eq!(ww.len(), 51);
}

#[test]
fn addresses_over_the_limit_are_one_finding_with_every_address() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let mut log = String::new();
    for a in 1..=21 {
        for i in 0..12 {
            log.push_str(&format!(
                "2026-11-25T09:00:{i:02}+0100 h sshd[1]: Failed password for anna from 203.0.113.{a} port 1 ssh2\n"
            ));
        }
    }
    write(root, "/var/log/auth.log", &log, 0o644);
    let report = run_scan(
        &SysRoot::new(root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::AuthLogs], ..ScanOptions::default() },
        &|_| {},
    );
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "AUTH-SSH-BRUTEFORCE").collect();
    assert_eq!(found.len(), 21, "20 one by one and one for the rest");
    let rest = found.iter().find(|f| f.title.contains("not listed one by one")).expect("rest");
    assert_eq!(rest.subjects.len(), 1);
    assert!(!report.notes.iter().any(|n| n.contains("not listed")), "{:?}", report.notes);
}

#[test]
fn a_home_with_too_many_programs_is_a_gap_that_names_it_and_not_the_other_homes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/etc/passwd",
        "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/bash\n",
        0o644,
    );
    for i in 0..5001 {
        write(root, &format!("/home/anna/.local/bin/t{i:04}"), "#!/bin/sh\ntrue\n", 0o755);
    }
    write(root, "/home/bo/.local/bin/mine", "#!/bin/sh\ntrue\n", 0o755);
    let report = run_scan(
        &SysRoot::new(root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() },
        &|_| {},
    );
    let gaps: Vec<&String> = report.module_status.iter().flat_map(|m| &m.gaps).collect();
    assert!(gaps.iter().any(|g| g.contains("/home/anna") && g.contains("not recorded")), "{gaps:?}");
    assert!(!gaps.iter().any(|g| g.contains("/home/bo")), "{gaps:?}");
    let programs = report.inventory.home_programs.expect("recorded");
    assert!(
        programs.contains_key("/home/bo/.local/bin/mine"),
        "one crowded home does not use up the limit of the others"
    );
}
