//! Writable and executable anonymous memory in a program that never builds code.

use scanner::config::Config;
use scanner::mapped::anonymous_rwx;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn process(root: &Path, pid: u32, exe: &str, maps: &str) {
    let name = exe.rsplit('/').next().expect("name");
    write(root, exe, b"\x7fELF-program");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
    );
    write(root, &format!("/proc/{pid}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t0 0 0 0\n"));
    write(root, &format!("/proc/{pid}/cmdline"), format!("{exe}\0"));
    write(root, &format!("/proc/{pid}/maps"), maps);
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
}

const NORMAL: &str = "55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 /usr/sbin/sshd\n\
7ffd1000000-7ffd1021000 rw-p 00000000 00:00 0 [stack]\n\
7f0000000000-7f0000021000 rw-p 00000000 00:00 0\n";
const INJECTED: &str = "55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 /usr/sbin/sshd\n\
7f1111000000-7f1111001000 rwxp 00000000 00:00 0\n";

fn found(root: &Path) -> Vec<String> {
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
        .findings
        .into_iter()
        .filter(|f| f.rule == "PROC-ANON-EXEC")
        .map(|f| f.evidence)
        .collect()
}

#[test]
fn only_anonymous_rwx_areas_count() {
    assert!(anonymous_rwx(NORMAL).is_empty());
    assert_eq!(anonymous_rwx(INJECTED), ["7f1111000000-7f1111001000"]);
    // a named area, the stack with execute rights, and a file mapping are not "anonymous"
    assert!(anonymous_rwx("7f00-7f10 rwxp 00000000 08:01 55 /usr/lib/x.so\n").is_empty());
    assert!(anonymous_rwx("7f00-7f10 rwxp 00000000 00:00 0 [stack]\n").is_empty());
}

#[test]
fn injected_memory_in_sshd_is_found_and_a_normal_sshd_or_a_jit_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    process(root, 300, "/usr/sbin/sshd", NORMAL);
    assert!(found(root).is_empty());
    process(root, 301, "/usr/bin/python3.13", INJECTED);
    assert!(found(root).is_empty(), "a program that may build code");
    process(root, 302, "/usr/sbin/cron", INJECTED);
    let hits = found(root);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("7f1111000000-7f1111001000"), "{}", hits[0]);
}
