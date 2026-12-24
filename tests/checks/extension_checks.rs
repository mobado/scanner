//! systemd's system and configuration extensions (`systemd-sysext`, `systemd-confext`), which lay
//! files over `/usr`, `/opt` and `/etc`. Made-up files in a temporary folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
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

/// (path, severity) of each PERS-SYSEXT finding.
fn extensions(report: &Report) -> Vec<(String, Severity)> {
    let mut found: Vec<(String, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-SYSEXT")
        .map(|f| (f.path.clone().unwrap_or_default(), f.severity))
        .collect();
    found.sort();
    found
}

#[test]
fn every_extension_is_reported_and_one_in_use_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    assert_eq!(extensions(&scan(root)), []);
    // a folder extension, an image, and a link to one, in each place the manual names
    write(root, "/var/lib/extensions/tools/usr/lib/extension-release.d/extension-release.tools", "ID=debian\n");
    write(root, "/var/lib/extensions/tools/usr/bin/sudo", "#!/bin/sh\n");
    write(root, "/etc/extensions/x.raw", "image");
    fs::create_dir_all(root.join("run/extensions")).expect("mkdir");
    symlink("/var/tmp/y.raw", root.join("run/extensions/y.raw")).expect("link");
    write(root, "/var/lib/confexts/etc-x.raw", "image");
    write(root, "/usr/local/lib/confexts/c/etc/extension-release.d/extension-release.c", "ID=debian\n");
    let report = scan(root);
    assert_eq!(
        extensions(&report),
        [
            ("/etc/extensions/x.raw".to_string(), Severity::Medium),
            ("/run/extensions/y.raw".to_string(), Severity::Medium),
            ("/usr/local/lib/confexts/c".to_string(), Severity::Medium),
            ("/var/lib/confexts/etc-x.raw".to_string(), Severity::Medium),
            ("/var/lib/extensions/tools".to_string(), Severity::Medium),
        ]
    );
    // the small release file of a folder extension is recorded for the baseline
    let release = "/var/lib/extensions/tools/usr/lib/extension-release.d/extension-release.tools";
    assert!(report.inventory.persistence_files.contains_key(release));
    assert_eq!(scanner::baseline::newly_tracked_since(release), Some("0.40.62"));

    // switched on at boot: High
    fs::create_dir_all(root.join("etc/systemd/system/sysinit.target.wants")).expect("mkdir");
    symlink(
        "/usr/lib/systemd/system/systemd-sysext.service",
        root.join("etc/systemd/system/sysinit.target.wants/systemd-sysext.service"),
    )
    .expect("link");
    let levels: Vec<(String, Severity)> = extensions(&scan(root));
    assert!(levels.iter().filter(|(p, _)| p.contains("/extensions/")).all(|(_, s)| *s == Severity::High), "{levels:?}");
    assert!(levels.iter().filter(|(p, _)| p.contains("/confexts/")).all(|(_, s)| *s == Severity::Medium), "{levels:?}");
}

#[test]
fn an_extension_laid_over_usr_now_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/extensions/x.raw", "image");
    write(
        root,
        "/proc/1/mountinfo",
        "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n90 22 0:50 / /usr ro,relatime shared:40 - overlay sysext ro,lowerdir=/run/systemd/sysext/meta/usr:/usr\n",
    );
    assert_eq!(extensions(&scan(root)), [("/var/lib/extensions/x.raw".to_string(), Severity::High)]);
}
