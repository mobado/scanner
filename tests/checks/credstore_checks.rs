//! systemd's credential store: files that services take in at start (`ImportCredential=`), among
//! them tmpfiles lines, root's SSH keys, passwords, sysusers, udev and sysctl settings. Made-up
//! files in a temporary folder; a credential's content is never shown.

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

/// (rule, path, severity) of the findings about the credential store.
fn found(report: &Report) -> Vec<(String, String, Severity)> {
    let mut out: Vec<(String, String, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.path.as_deref().is_some_and(|p| p.contains("/credstore")))
        .map(|f| (f.rule.clone(), f.path.clone().unwrap_or_default(), f.severity))
        .collect();
    out.sort();
    out
}

const SECRET: &str = "Zq9-very-secret-value";

#[test]
fn credentials_that_change_root_s_logins_or_rules_are_high_and_never_shown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    assert_eq!(found(&scan(root)), []);
    write(root, "/etc/credstore/ssh.authorized_keys.root", &format!("ssh-ed25519 AAAA{SECRET} x\n"));
    write(root, "/run/credstore/passwd.plaintext-password.root", SECRET);
    write(root, "/usr/lib/credstore/sysusers.extra", &format!("u evil 0 - /root {SECRET}\n"));
    write(root, "/etc/credstore.encrypted/udev.rules.x", SECRET);
    write(root, "/usr/local/lib/credstore/sysctl.extra", "kernel.modules_disabled=0\n");
    // the tmpfiles lines go through the same judgment as tmpfiles.d's
    write(
        root,
        "/etc/credstore/tmpfiles.extra",
        &format!("f+ /etc/sudoers.d/x 0440 root root - evil ALL=(ALL) NOPASSWD: ALL # {SECRET}\n"),
    );
    // a credential of a service of one's own, with another name, is Low
    write(root, "/etc/credstore/myapp.token", SECRET);
    let report = scan(root);
    assert_eq!(
        found(&report),
        [
            ("PERS-CREDSTORE".to_string(), "/etc/credstore.encrypted/udev.rules.x".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/myapp.token".to_string(), Severity::Low),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/ssh.authorized_keys.root".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/run/credstore/passwd.plaintext-password.root".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/usr/lib/credstore/sysusers.extra".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/usr/local/lib/credstore/sysctl.extra".to_string(), Severity::High),
            ("PERS-TMPFILES".to_string(), "/etc/credstore/tmpfiles.extra".to_string(), Severity::High),
        ]
    );
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains(SECRET), "a credential's content is shown");
    assert!(!json.contains("NOPASSWD"), "a credential's content is shown");
    // a tmpfiles credential that writes nowhere guarded is still told, as Medium
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/credstore/tmpfiles.extra", "d /var/cache/myapp 0755 root root -\n");
    assert_eq!(
        found(&scan(dir.path())),
        [("PERS-CREDSTORE".to_string(), "/etc/credstore/tmpfiles.extra".to_string(), Severity::Medium)]
    );
}

#[test]
fn autologin_and_login_without_a_password_are_high_and_network_settings_medium() {
    // Debian 13's getty units import agetty.*, login.* and tty.<kind>.<name>.agetty.* / .login.*;
    // agetty reads agetty.autologin, login reads login.noauth. systemd-networkd imports network.*
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/credstore/agetty.autologin", "root");
    write(root, "/etc/credstore/login.noauth", "yes");
    write(root, "/etc/credstore/tty.virtual.tty1.agetty.autologin", "root");
    write(root, "/etc/credstore/tty.serial.ttyS0.login.noauth", "yes");
    write(root, "/etc/credstore/network.network.50-x", "[Match]\nName=*\n");
    // what is only shown on the screen stays Low
    write(root, "/etc/credstore/login.motd", "hello");
    assert_eq!(
        found(&scan(root)),
        [
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/agetty.autologin".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/login.motd".to_string(), Severity::Low),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/login.noauth".to_string(), Severity::High),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/network.network.50-x".to_string(), Severity::Medium),
            ("PERS-CREDSTORE".to_string(), "/etc/credstore/tty.serial.ttyS0.login.noauth".to_string(), Severity::High),
            (
                "PERS-CREDSTORE".to_string(),
                "/etc/credstore/tty.virtual.tty1.agetty.autologin".to_string(),
                Severity::High
            ),
        ]
    );
}
