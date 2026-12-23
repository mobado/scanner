//! CORR-DOWNLOAD-CALLS-OUT: what five Snowlight samples did in the offline lab. A small program with
//! a hash as its name, run straight from the download folder, tried to connect to an internet
//! address, and every finding about it was only Medium. Made up in a temporary folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const RULE: &str = "CORR-DOWNLOAD-CALLS-OUT";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn machine(root: &Path) {
    write(
        root,
        "/etc/passwd",
        format!("root:x:0:0:root:/root:/bin/bash\nanna:x:{}:{}::/home/anna:/bin/bash\n", uid(), uid()),
    );
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
}

/// A process of anna's running `exe`, with one socket.
fn process(root: &Path, pid: u32, exe: &str) {
    let base = format!("/proc/{pid}");
    let uid = uid();
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (x) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\tx\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    symlink("socket:[901]", root.join(format!("proc/{pid}/fd/3"))).expect("socket");
}

/// /proc/net/tcp: a connection being set up (SYN_SENT) from a local port to `remote`, as /proc writes
/// it (address and port in hexadecimal, address in little-endian order).
fn connecting(root: &Path, remote: &str) {
    write(
        root,
        "/proc/net/tcp",
        format!(
            "header\n   0: 0F02000A:A1B2 {remote} 02 00000000:00000000 00:00000000 00000000  {}        0 901 2 0 0\n",
            uid()
        ),
    );
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::NetProc, ModuleId::ProcAudit], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn severity_of(report: &Report) -> Option<Severity> {
    report.findings.iter().find(|f| f.rule == RULE).map(|f| f.severity)
}

#[test]
fn a_program_in_the_download_folder_that_calls_out_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let program = "/home/anna/Downloads/07f2f12106ce96e022e8de9938ea85f57a99a990567ef300d5b80b87b104f3c1";
    write(&root, program, b"\x7fELF small dropper");
    process(&root, 700, program);
    // 106.14.90.51 port 4444, as one of the samples tried
    connecting(&root, "335A0E6A:115C");
    let report = scan(&root);
    assert_eq!(
        severity_of(&report),
        Some(Severity::High),
        "{:#?}",
        report.findings.iter().map(|f| (&f.rule, f.severity)).collect::<Vec<_>>()
    );
    let f = report.findings.iter().find(|f| f.rule == RULE).expect("finding");
    assert!(f.evidence.contains("connects to 106.14.90.51 port 4444"), "{}", f.evidence);
}

#[test]
fn not_without_the_internet_nor_outside_the_download_folder_nor_for_an_appimage() {
    // the same program on this computer only
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let program = "/home/anna/Downloads/tool";
    write(&root, program, b"\x7fELF tool");
    process(&root, 700, program);
    connecting(&root, "0100007F:1F90");
    assert_eq!(severity_of(&scan(&root)), None, "a connection to this computer only");

    // an application the user keeps in their home folder, or an AppImage left in Downloads
    for program in [
        "/home/anna/Applications/editor",
        "/home/anna/.local/share/apps/editor/editor",
        "/home/anna/Downloads/Editor-1.2-x86_64.AppImage",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        machine(&root);
        write(&root, program, b"\x7fELF editor");
        process(&root, 700, program);
        connecting(&root, "335A0E6A:01BB");
        assert_eq!(severity_of(&scan(&root)), None, "{program}");
    }
}
