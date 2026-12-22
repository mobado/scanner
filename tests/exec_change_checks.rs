//! A process that runs another program (`execve`) keeps its id and its start time. One that does so
//! once (as most programs do when they start) is read again and taken as it is then; one whose id
//! a new process took is left out; and one that changes its program at every reading does not drop
//! out of the scan: it stays with what does not depend on the program, and is a finding of its own.

use scanner::config::Config;
use scanner::modules::{Collector, ScanCtx};
use scanner::procinfo::{read_proc_checked, ProcInfo};
use scanner::SysRoot;
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// Process 88, started at `started`, running `program` (one of a few files of the test root).
fn set_up(root: &Path, started: u64, program: &str) {
    let name = program.rsplit('/').next().expect("name");
    write(root, "/proc/88/stat", &format!("88 ({name}) S 1 88 88 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {started} 0 0\n"));
    write(root, "/proc/88/status", &format!("Name:\t{name}\nTgid:\t88\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n"));
    write(root, "/proc/88/cmdline", &format!("{program}\0--from-{name}\0"));
    write(root, program, &format!("program {name}\n"));
    let exe = root.join("proc/88/exe");
    let _ = fs::remove_file(&exe);
    symlink(program, exe).expect("exe");
    fs::create_dir_all(root.join("proc/88/fd")).expect("fd");
    let socket = root.join("proc/88/fd/3");
    if fs::symlink_metadata(&socket).is_err() {
        symlink("socket:[4242]", socket).expect("socket");
    }
}

#[test]
fn a_program_that_runs_another_once_is_read_as_the_second() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    set_up(root, 5000, "/usr/bin/wrapper");
    let sys = SysRoot::new(root);
    let once = Cell::new(true);
    let p = read_proc_checked(&sys, 88, || {
        if once.replace(false) {
            set_up(root, 5000, "/usr/bin/real");
        }
    })
    .expect("a process that ran another program once is still there");
    assert!(!p.program_changing, "{p:?}");
    // everything read is of the second program, nothing of the first
    assert!(p.exe.as_deref().is_some_and(|e| e.ends_with("/usr/bin/real")), "{:?}", p.exe);
    assert_eq!(p.cmdline, ["/usr/bin/real", "--from-real"]);
    assert_eq!(p.comm, "real");
}

#[test]
fn a_new_process_with_the_same_id_is_not_taken_for_the_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    set_up(root, 5000, "/usr/bin/first");
    let sys = SysRoot::new(root);
    assert!(read_proc_checked(&sys, 88, || set_up(root, 9000, "/usr/bin/other")).is_none());
}

#[test]
fn a_process_that_changes_its_program_at_every_reading_stays_and_is_a_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    set_up(root, 5000, "/usr/bin/a0");
    let sys = SysRoot::new(root);
    let n = Cell::new(0);
    let p = read_proc_checked(&sys, 88, || {
        n.set(n.get() + 1);
        set_up(root, 5000, &format!("/usr/bin/a{}", n.get() % 8));
    })
    .expect("a process that keeps changing its program must not drop out");
    assert!(p.program_changing, "{p:?}");
    assert_eq!((p.pid, p.ppid, p.uid, p.start_ticks), (88, 1, 1000, Some(5000)));
    // what belongs to the process stays: its sockets, so a connection has its owner
    assert_eq!(p.socket_fds, [(3, 4242)]);
    // what belongs to a program is not taken from any of them, so that two are not mixed
    assert!(p.exe.is_none() && p.exe_id.is_none() && p.cmdline.is_empty(), "{p:?}");
    // and nothing is read of it later, as of whichever program it runs then
    assert!(!p.is_still_there(&sys));

    let cfg = Config::default();
    let processes: Vec<ProcInfo> = vec![p];
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &processes,
        accounts: Vec::new(),
    };
    let mut col = Collector::default();
    scanner::modules::proc_audit::run(&ctx, &mut col);
    let found: Vec<&str> = col.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(found.contains(&"PROC-PROGRAM-CHANGING"), "{found:?}");
}

#[test]
fn a_process_read_as_it_is_is_no_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    set_up(root, 5000, "/usr/bin/calm");
    let sys = SysRoot::new(root);
    let p = read_proc_checked(&sys, 88, || {}).expect("process");
    assert!(!p.program_changing);
    let cfg = Config::default();
    let processes = vec![p];
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &processes,
        accounts: Vec::new(),
    };
    let mut col = Collector::default();
    scanner::modules::proc_audit::run(&ctx, &mut col);
    assert!(!col.findings.iter().any(|f| f.rule == "PROC-PROGRAM-CHANGING"));
}
