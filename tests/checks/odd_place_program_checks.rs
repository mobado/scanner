//! Programs of no package that run from places where programs do not belong: a web folder, /etc,
//! /dev, /run, a hidden folder or file outside the home folders, or a place that the system
//! account running it can write to. A hacked web server often looks like `/var/www/html/a`, run by
//! www-data, connected to the internet on port 443. Made-up processes in a folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const RULE: &str = "PROC-ODD-PLACE";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn machine(root: &Path) {
    write(
        root,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nanna:x:1000:1000::/home/anna:/bin/bash\n",
    );
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
}

/// A process of `uid` running `exe` (an ELF file of no package), with one socket (inode 900+pid).
fn process(root: &Path, pid: u32, uid: u32, exe: &str) {
    write(root, exe, b"\x7fELF a program");
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (a) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\ta\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    symlink(format!("socket:[{}]", 900 + pid), root.join(format!("proc/{pid}/fd/3"))).expect("socket");
}

/// /proc/net/tcp: process `pid`'s socket connected to 106.14.90.51 port 443.
fn online(root: &Path, pids: &[(u32, u32)]) {
    let mut text = String::from("header\n");
    for (i, (pid, uid)) in pids.iter().enumerate() {
        text.push_str(&format!(
            "   {i}: 0F02000A:{:04X} 335A0E6A:01BB 01 00000000:00000000 00:00000000 00000000  {uid}        0 {} 2 0 0\n",
            40000 + i,
            900 + pid
        ));
    }
    write(root, "/proc/net/tcp", text);
}

/// The scan, with each module in a process of its own as a real scan runs them, and in this process:
/// both must say the same (proc_audit cannot see net_proc's connections; the linking step can).
fn scan(root: &Path) -> Report {
    let apart = ScanOptions {
        modules: vec![ModuleId::NetProc, ModuleId::ProcAudit],
        module_program: Some(std::path::PathBuf::from(env!("CARGO_BIN_EXE_scanner"))),
        ..ScanOptions::default()
    };
    let together = ScanOptions { module_program: None, ..apart.clone() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &apart, &|_| {});
    let here = run_scan(&SysRoot::new(root), &Config::default(), &together, &|_| {});
    let odd = |r: &Report| -> Vec<(Severity, String)> {
        r.findings.iter().filter(|f| f.rule == RULE).map(|f| (f.severity, f.evidence.clone())).collect()
    };
    assert_eq!(odd(&report), odd(&here), "in processes of their own and in one process");
    report
}

fn level(report: &Report, exe: &str) -> Option<Severity> {
    report.findings.iter().filter(|f| f.rule == RULE && f.evidence.contains(exe)).map(|f| f.severity).max()
}

/// (program, uid) of the action list's table.
const CASES: [(&str, u32); 7] = [
    ("/var/www/html/a", 33),
    ("/usr/share/.x", 33),
    ("/etc/.x/a", 0),
    ("/dev/x", 0),
    ("/run/x", 0),
    ("/var/lib/.a/a", 0),
    ("/srv/www/site/.cache/b", 33),
];

#[test]
fn a_program_of_no_package_in_an_odd_place_on_the_internet_is_high() {
    for (exe, uid) in CASES {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        machine(&root);
        process(&root, 700, uid, exe);
        online(&root, &[(700, uid)]);
        let report = scan(&root);
        let all: Vec<_> = report.findings.iter().map(|f| (f.severity, f.rule.clone())).collect();
        assert_eq!(level(&report, exe), Some(Severity::High), "{exe}: {all:?}");
    }
}

#[test]
fn the_same_programs_without_the_network_are_medium() {
    for (exe, uid) in CASES {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        machine(&root);
        process(&root, 700, uid, exe);
        assert_eq!(level(&scan(&root), exe), Some(Severity::Medium), "{exe}");
    }
}

#[test]
fn a_system_account_that_runs_a_program_from_where_it_can_write_is_high_on_the_internet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    // a folder anyone can write to, which www-data can too
    process(&root, 700, 33, "/var/cache/thing/agent");
    fs::set_permissions(root.join("var/cache/thing"), fs::Permissions::from_mode(0o777)).expect("chmod");
    online(&root, &[(700, 33)]);
    assert_eq!(level(&scan(&root), "/var/cache/thing/agent"), Some(Severity::High));
    // the same folder closed to it: not this rule
    fs::set_permissions(root.join("var/cache/thing"), fs::Permissions::from_mode(0o755)).expect("chmod");
    if !scanner::sys::is_root() {
        // (as root every folder is the scanner's own: the test would not say anything)
        let report = scan(&root);
        assert_eq!(level(&report, "/var/cache/thing/agent"), None);
    }
}

#[test]
fn ordinary_places_and_a_container_are_judged_as_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    process(&root, 700, 0, "/opt/app/bin/a");
    process(&root, 701, 0, "/usr/local/bin/b");
    process(&root, 702, 1000, "/home/anna/.local/bin/c");
    process(&root, 703, 0, "/opt/.hidden/d");
    // a process in a mount namespace of its own (a container): its paths are the container's
    process(&root, 704, 0, "/etc/.x/e");
    fs::create_dir_all(root.join("proc/704/ns")).expect("ns");
    symlink("mnt:[4026531841]", root.join("proc/704/ns/mnt")).expect("ns");
    fs::create_dir_all(root.join("proc/self/ns")).expect("ns");
    symlink("mnt:[4026531840]", root.join("proc/self/ns/mnt")).expect("ns");
    fs::create_dir_all(root.join("proc/1/ns")).expect("ns");
    symlink("mnt:[4026531840]", root.join("proc/1/ns/mnt")).expect("ns");
    online(&root, &[(700, 0), (701, 0), (702, 1000), (703, 0), (704, 0)]);
    let report = scan(&root);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == RULE).map(|f| f.evidence.clone()).collect();
    assert!(found.is_empty(), "{found:?}");
}
