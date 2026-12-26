//! A program that takes the name of a system command in a folder that comes first in the search
//! path (`/usr/local/bin`, `~/.local/bin`, `~/bin`): `sudo` there reads the password. Made-up files
//! in a temporary folder.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::modules::Inventory;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn program(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    symlink(target, p).expect("link");
}

/// A computer with the system's own commands and one person, anna.
fn computer(root: &Path) {
    program(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000:Anna:/home/anna:/bin/bash\n");
    fs::set_permissions(root.join("etc/passwd"), fs::Permissions::from_mode(0o644)).expect("chmod");
    for name in ["sudo", "su", "ssh", "ls", "ps", "gpg", "systemctl"] {
        program(root, &format!("/usr/bin/{name}"), "\x7fELF");
    }
    fs::create_dir_all(root.join("home/anna")).expect("home");
}

/// (path, severity) of each PERS-COMMAND-SHADOW finding.
fn shadows(root: &Path) -> Vec<(String, Severity)> {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let mut found: Vec<(String, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-COMMAND-SHADOW")
        .map(|f| (f.path.clone().unwrap_or_default(), f.severity))
        .collect();
    found.sort();
    found
}

#[test]
fn a_false_sudo_earlier_in_the_search_path_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root);
    program(root, "/usr/local/bin/sudo", "#!/bin/sh\nread -s p; echo \"$p\" >> /tmp/.p; exec /usr/bin/sudo \"$@\"\n");
    program(root, "/home/anna/.local/bin/sudo", "#!/bin/sh\nexec /usr/bin/sudo \"$@\"\n");
    // a link to a program of anna's own is the same as the program
    program(root, "/home/anna/.cache/g", "#!/bin/sh\n");
    link(root, "/home/anna/bin/gpg", "/home/anna/.cache/g");
    // the others are Medium: they take no password, but can hide or change what is shown
    program(root, "/home/anna/bin/ls", "#!/bin/sh\n");
    program(root, "/usr/local/sbin/systemctl", "#!/bin/sh\n");
    assert_eq!(
        shadows(root),
        [
            ("/home/anna/.local/bin/sudo".to_string(), Severity::High),
            ("/home/anna/bin/gpg".to_string(), Severity::High),
            ("/home/anna/bin/ls".to_string(), Severity::Medium),
            ("/usr/local/bin/sudo".to_string(), Severity::High),
            ("/usr/local/sbin/systemctl".to_string(), Severity::Medium),
        ]
    );
}

#[test]
fn a_link_to_the_real_program_and_other_names_give_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root);
    link(root, "/usr/local/bin/ssh", "/usr/bin/ssh");
    link(root, "/home/anna/.local/bin/sudo", "../../../../usr/bin/sudo");
    link(root, "/home/anna/bin/ps", "/bin/ps");
    link(root, "/bin", "usr/bin");
    program(root, "/usr/local/bin/mytool", "#!/bin/sh\n");
    program(root, "/home/anna/.local/bin/pip", "#!/bin/sh\n");
    // a folder of that name is no program
    fs::create_dir_all(root.join("home/anna/bin/su")).expect("mkdir");
    assert_eq!(shadows(root), []);
}

#[test]
fn programs_in_bin_of_a_home_are_recorded_and_new_to_an_older_baseline_only_once_it_records_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root);
    program(root, "/home/anna/bin/tool", "#!/bin/sh\necho hello\n");
    let opts = ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let recorded = report.inventory.home_programs.clone().unwrap_or_default();
    assert!(recorded.contains_key("/home/anna/bin/tool"), "{recorded:?}");
    // a baseline of 0.40.61 did not record ~/bin: what is there is not new to it
    let inv = Inventory { home_programs: Some(recorded), ..Default::default() };
    let new_to = |version: &str| {
        let mut base = Baseline::from_report(&Report::default());
        base.modules = vec!["fs_perms".to_string()];
        base.scanner_version = version.to_string();
        base.home_programs = Some(BTreeMap::new());
        let (findings, _) = scanner::baseline::compare(&base, &inv, &["fs_perms".to_string()]);
        findings.iter().filter(|f| f.rule == "BASE-HOME-PROGRAM-NEW").count()
    };
    assert_eq!(new_to("0.40.61"), 0);
    assert_eq!(new_to("0.40.62"), 1);
}

#[test]
fn more_system_commands_that_can_be_shadowed_are_known() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root);
    let names = ["apt-get", "journalctl", "lsmod", "netstat", "find", "top"];
    for name in names {
        program(root, &format!("/usr/local/bin/{name}"), "#!/bin/sh\n");
    }
    let found = shadows(root);
    for name in names {
        assert!(found.contains(&(format!("/usr/local/bin/{name}"), Severity::Medium)), "{name}: {found:?}");
    }
}
