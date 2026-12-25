//! A text console that logs a user in by itself (`agetty --autologin`): root is High, a user who
//! can become root Medium, anyone else Low, and getty units without it are quiet. Made-up files in
//! a temporary folder.

use scanner::config::Config;
use scanner::modules::persistence::getty::autologin_user;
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

fn machine(root: &Path) {
    write(
        root,
        "/etc/passwd",
        "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/bash\n",
    );
    write(root, "/etc/group", "root:x:0:\nsudo:x:27:anna\nanna:x:1000:\nbo:x:1001:\n");
    // Debian 13's own unit logs no one in
    write(
        root,
        "/usr/lib/systemd/system/getty@.service",
        "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear - ${TERM}\n",
    );
}

fn levels(report: &Report) -> Vec<Severity> {
    report.findings.iter().filter(|f| f.rule == "PERS-GETTY-AUTOLOGIN").map(|f| f.severity).collect()
}

#[test]
fn every_way_of_writing_the_autologin_option_is_read() {
    for (line, user) in [
        ("-/sbin/agetty --autologin root --noclear %I $TERM", Some("root")),
        ("-/sbin/agetty --autologin=root --noclear %I $TERM", Some("root")),
        ("-/sbin/agetty -a root %I 115200", Some("root")),
        ("/sbin/agetty -aroot %I", Some("root")),
        ("/sbin/agetty -8a root %I", Some("root")),
        ("@/sbin/agetty agetty -a anna tty1", Some("anna")),
        ("/sbin/getty --noclear -a bo tty2", Some("bo")),
        ("/sbin/agetty -o '-p -- \\u' --noclear - $TERM", None),
        ("/sbin/agetty -l /bin/login -a anna tty3", Some("anna")),
        ("/sbin/agetty -la /bin/login tty3", None),
        ("/sbin/agetty --login-program -a tty3", None),
        ("/usr/bin/echo --autologin root", None),
        // agetty takes a long option by any start that names it alone (0.40.65 missed these)
        ("/sbin/agetty --auto root tty1", Some("root")),
        ("/sbin/agetty --autol=root tty1", Some("root")),
        ("/sbin/agetty --a root tty1", Some("root")),
        ("/sbin/agetty --lo /bin/login --auto anna tty1", None),
        // through a shell or env
        ("/bin/sh -c \"exec agetty -a root tty1\"", Some("root")),
        ("/usr/bin/env agetty -a root tty9", Some("root")),
        ("-/bin/bash -c 'sleep 1; /sbin/agetty --autologin anna tty2'", Some("anna")),
        // no login prompt, and a shell in place of login: root's shell at once
        ("/sbin/agetty -n -l /bin/bash tty9", Some("root")),
        ("/sbin/agetty --skip-login --login-program=/bin/sh tty9", Some("root")),
        ("/sbin/agetty -nl/bin/bash tty9", Some("root")),
        ("/sbin/agetty -n -l /bin/login tty9", None),
        ("/sbin/agetty -n tty9", None),
        ("/sbin/agetty -l /bin/bash tty9", None),
    ] {
        assert_eq!(autologin_user(line).as_deref(), user, "{line}");
    }
}

#[test]
fn a_console_that_logs_a_user_in_by_itself_is_told_by_who_it_is() {
    for (user, level) in
        [("root", Severity::High), ("toor", Severity::High), ("anna", Severity::Medium), ("bo", Severity::Low)]
    {
        for file in [
            "/etc/systemd/system/getty@tty1.service.d/autologin.conf",
            "/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf",
            "/etc/systemd/system/console.service",
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = dir.path();
            machine(root);
            write(
                root,
                file,
                &format!("[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin {user} --noclear %I $TERM\n"),
            );
            assert_eq!(levels(&scan(root)), vec![level], "{user} in {file}");
        }
    }
}

#[test]
fn getty_units_without_automatic_login_are_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    write(root, "/etc/systemd/system/getty@tty1.service.d/noclear.conf", "[Service]\nTTYVTDisallocate=no\n");
    write(root, "/etc/systemd/system/getty@tty2.service.d/x.conf", "[Service]\nEnvironment=X=--autologin root\n");
    assert!(levels(&scan(root)).is_empty());
}
