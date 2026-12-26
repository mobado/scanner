//! Libraries in /usr/local/lib take the place of the system's (0.40.68): Debian's ld.so.conf.d
//! puts /usr/local/lib and its multiarch folder before /usr/lib, and after ldconfig git loaded
//! /usr/local/lib/libz.so.1 instead of Debian's. Each library there is recorded; one with a
//! system library's name is reported, High for one that logins and root's programs load.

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

fn shadows(report: &Report) -> Vec<(String, Severity)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-LIB-SHADOW")
        .map(|f| (f.evidence.lines().next().unwrap_or("").to_string(), f.severity))
        .collect()
}

#[test]
fn a_local_library_with_a_system_name_is_reported_and_others_are_recorded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    for name in ["libz.so.1", "libkeyutils.so.1", "libpng16.so.16"] {
        write(root, &format!("/usr/lib/x86_64-linux-gnu/{name}"), "system");
    }
    write(root, "/usr/local/lib/libz.so.1", "mine");
    write(root, "/usr/local/lib/x86_64-linux-gnu/libkeyutils.so.1", "mine");
    write(root, "/usr/local/lib/glibc-hwcaps/x86-64-v3/libpng16.so.16", "mine");
    write(root, "/usr/local/lib/libmything.so.2", "mine");
    std::os::unix::fs::symlink("libz.so.1", root.join("usr/local/lib/libz.so")).expect("link");
    let report = scan(root);
    let found = shadows(&report);
    assert!(found.contains(&("/usr/local/lib/libz.so.1".to_string(), Severity::High)), "{found:?}");
    assert!(
        found.contains(&("/usr/local/lib/x86_64-linux-gnu/libkeyutils.so.1".to_string(), Severity::High)),
        "{found:?}"
    );
    assert!(
        found.contains(&("/usr/local/lib/glibc-hwcaps/x86-64-v3/libpng16.so.16".to_string(), Severity::Medium)),
        "{found:?}"
    );
    assert!(!found.iter().any(|(p, _)| p.contains("libmything")), "{found:?}");
    // recorded, also the one of its own and the link, and new to an older baseline's version only
    let recorded = serde_json::to_string(&report.inventory).expect("json");
    for path in [
        "/usr/local/lib/libmything.so.2",
        "/usr/local/lib/libz.so",
        "/usr/local/lib/glibc-hwcaps/x86-64-v3/libpng16.so.16",
    ] {
        assert!(recorded.contains(path), "{path} not recorded");
        assert!(scanner::baseline::newly_tracked(path), "{path}");
    }
    assert!(!scanner::baseline::newly_tracked("/usr/local/lib/systemd/system/x.service"));
}
