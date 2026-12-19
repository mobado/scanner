//! The scanner's own administrator dialogs, cancelled or typed wrong, are shown and say that they are
//! the scanner's. Made-up log lines in a temporary folder.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;

fn scan(log: &str) -> Vec<Finding> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("var/log/auth.log");
    fs::create_dir_all(path.parent().expect("folder")).expect("mkdir");
    fs::write(&path, log).expect("write");
    let opts = ScanOptions { modules: vec![ModuleId::AuthLogs], ..ScanOptions::default() };
    run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {}).findings
}

fn polkit(action: &str, second: u32) -> String {
    let program =
        if action.starts_with("org.scanner.") { "/usr/libexec/scanner/scan-helper-read" } else { "/usr/bin/udisksctl" };
    format!("2026-11-25T10:00:{second:02}+0100 h polkitd[2]: Operator of unix-session:2 FAILED to authenticate to gain authorization for action {action} for unix-process:5:1 [{program}] (owned by unix-user:anna)\n")
}

fn pkexec(command: &str, second: u32) -> String {
    format!("2026-11-25T10:01:{second:02}+0100 h pkexec[9]: anna: Error executing command as another user: Not authorized [USER=root] [COMMAND={command}]\n")
}

#[test]
fn the_scanners_own_dialogs_are_shown_and_say_so() {
    let log = polkit("org.scanner.helper.scan", 0) + &pkexec("/usr/libexec/scanner/scan-helper-change", 0);
    let found = scan(&log);
    let polkit_finding = found.iter().find(|f| f.rule == "AUTH-POLKIT-FAILED").expect("still shown");
    assert!(polkit_finding.title.contains("the scanner's own"), "{}", polkit_finding.title);
    assert!(polkit_finding.description.contains("org.scanner.helper"), "{}", polkit_finding.description);
    let pkexec_finding = found.iter().find(|f| f.rule == "AUTH-PKEXEC-DENIED").expect("still shown");
    assert!(pkexec_finding.title.contains("the scanner's own") && pkexec_finding.description.contains("scan-helper-"));
}

#[test]
fn another_programs_dialog_is_not_called_the_scanners() {
    let found = scan(&(polkit("org.freedesktop.udisks2.filesystem-mount", 0) + &pkexec("/usr/bin/x", 0)));
    for rule in ["AUTH-POLKIT-FAILED", "AUTH-PKEXEC-DENIED"] {
        let f = found.iter().find(|f| f.rule == rule).unwrap_or_else(|| panic!("{rule}"));
        assert!(!f.title.contains("scanner's own") && !f.description.contains("scanner's own"), "{}", f.title);
    }
}

#[test]
fn a_mix_says_that_some_of_them_were() {
    let found = scan(&(polkit("org.scanner.helper.scan", 0) + &polkit("org.freedesktop.udisks2.filesystem-mount", 1)));
    let f = found.iter().find(|f| f.rule == "AUTH-POLKIT-FAILED").expect("shown");
    assert!(f.title.contains("some of them the scanner's own"), "{}", f.title);
    assert!(f.description.contains("the others are not"), "{}", f.description);
}
