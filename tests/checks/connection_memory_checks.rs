//! The connections in the report do not hold a copy of their process's whole command line each: a
//! process with megabytes of arguments and hundreds of sockets must not fill the memory of the
//! nightly service (`MemoryMax=2G`). Two long command lines stay apart, and a secret stays hidden
//! where the text is cut.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// A process with the command line `args` (NUL between them) and `sockets`.
fn process(root: &Path, pid: u32, args: &[String], sockets: std::ops::Range<u64>) {
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (app) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
    );
    write(root, &format!("{base}/status"), "Name:\tapp\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    let mut cmdline = args.join("\0");
    cmdline.push('\0');
    write(root, &format!("{base}/cmdline"), cmdline);
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink("/usr/bin/app", root.join(format!("proc/{pid}/exe"))).expect("exe");
    for (n, inode) in sockets.enumerate() {
        symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{}", n + 3))).expect("socket");
    }
}

fn udp_lines(inodes: std::ops::Range<u64>, first: usize) -> String {
    inodes
        .enumerate()
        .map(|(n, inode)| {
            let port = 20_000 + first + n;
            format!("   {}: 00000000:{port:04X} 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 {inode} 2 0 0\n", first + n)
        })
        .collect()
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn long_command_lines_of_many_sockets_are_kept_short_apart_and_hidden() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let filler = "x".repeat(256 * 1024);
    // the two differ only at their very end
    process(root, 400, &["/usr/bin/app".into(), filler.clone(), "first".into()], 10_000..10_300);
    process(root, 401, &["/usr/bin/app".into(), filler.clone(), "second".into()], 20_000..20_300);
    // a secret that begins just before where a cut could come
    let near = "y".repeat(2000);
    process(root, 402, &["/usr/bin/app".into(), near, "--password=TOPSECRETVALUE12345".into()], 30_000..30_010);
    write(
        root,
        "/proc/net/udp",
        format!(
            "header\n{}{}{}",
            udp_lines(10_000..10_300, 0),
            udp_lines(20_000..20_300, 300),
            udp_lines(30_000..30_010, 600)
        ),
    );
    let report = scan(root);
    let of = |pid: u32| -> Vec<&str> {
        report
            .inventory
            .connections
            .iter()
            .filter(|c| c.pid == Some(pid))
            .filter_map(|c| c.cmdline.as_deref())
            .collect()
    };
    let (first, second) = (of(400), of(401));
    assert_eq!(first.len(), 300, "the sockets of the first process were not all recorded");
    assert_eq!(second.len(), 300);
    let kept: usize = report.inventory.connections.iter().filter_map(|c| c.cmdline.as_ref()).map(String::len).sum();
    assert!(kept < 8 * 1024 * 1024, "{kept} bytes of command lines were kept for 610 sockets");
    assert_ne!(first[0], second[0], "two different command lines must stay apart");
    for text in of(402) {
        assert!(
            !text.contains("TOPSEC"),
            "a secret showed where the text was cut: {}",
            &text[text.len().saturating_sub(200)..]
        );
    }
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("TOPSEC"), "a secret is in the report");
}
