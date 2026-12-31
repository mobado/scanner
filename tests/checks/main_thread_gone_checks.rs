//! A process whose main thread has ended (`pthread_exit` in `main`) while its other threads run on:
//! the kernel shows the process as a zombie (state Z), and its program file, command line, open
//! files and memory map are only readable through a thread that still runs
//! (`/proc/<pid>/task/<tid>/`). Such a process is read through that thread, judged as any other,
//! and its state is reported. A real zombie (no thread left) is left out as before.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const RULE: &str = "PROC-MAIN-THREAD-GONE";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn stat(pid: u32, state: char) -> String {
    format!("{pid} (x) {state} 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 2 0 100 0 0\n")
}

/// Process `pid`, its main thread a zombie, with thread `pid + 1` running `exe` (when given).
fn leader_gone(root: &Path, pid: u32, exe: Option<&str>) {
    let base = format!("/proc/{pid}");
    write(root, &format!("{base}/stat"), stat(pid, 'Z'));
    write(
        root,
        &format!("{base}/status"),
        format!("Name:\tx\nState:\tZ (zombie)\nTgid:\t{pid}\nPPid:\t1\nUid:\t1000 1000 1000 1000\nThreads:\t2\n"),
    );
    write(root, &format!("{base}/cmdline"), "");
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    write(root, &format!("{base}/task/{pid}/stat"), stat(pid, 'Z'));
    let tid = pid + 1;
    let task = format!("{base}/task/{tid}");
    write(root, &format!("{task}/stat"), stat(tid, 'S'));
    write(
        root,
        &format!("{task}/status"),
        format!("Name:\tx\nState:\tS (sleeping)\nTgid:\t{pid}\nPPid:\t1\nUid:\t1000 1000 1000 1000\n"),
    );
    if let Some(exe) = exe {
        write(root, exe, b"\x7fELF a program");
        write(root, &format!("{task}/cmdline"), format!("{exe}\0-c\0x\0"));
        fs::create_dir_all(root.join(format!("proc/{pid}/task/{tid}/fd"))).expect("fd");
        symlink(exe, root.join(format!("proc/{pid}/task/{tid}/exe"))).expect("exe");
        symlink("socket:[4242]", root.join(format!("proc/{pid}/task/{tid}/fd/3"))).expect("socket");
    }
}

fn scan(root: &Path) -> Report {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit, ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_process_whose_main_thread_ended_is_read_through_a_running_thread_and_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    leader_gone(&root, 800, Some("/dev/shm/.x"));
    let sys = SysRoot::new(&root);
    let p = scanner::procinfo::read_proc(&sys, 800).expect("read");
    assert_eq!(p.state, 'Z');
    assert_eq!(p.live_thread, Some(801));
    assert_eq!(p.exe.as_deref(), Some("/dev/shm/.x"));
    assert_eq!(p.cmdline, ["/dev/shm/.x", "-c", "x"]);
    assert_eq!(p.socket_fds, [(3, 4242)]);
    let report = scan(&root);
    let gone: Vec<_> = report.findings.iter().filter(|f| f.rule == RULE).collect();
    assert_eq!(gone.len(), 1, "{:?}", report.findings.iter().map(|f| &f.rule).collect::<Vec<_>>());
    assert!(gone[0].severity >= Severity::Medium);
    assert!(gone[0].evidence.contains("thread 801"), "{}", gone[0].evidence);
    // and its program is judged as any other's: a hidden program in /dev/shm
    let about: Vec<_> =
        report.findings.iter().filter(|f| f.rule != RULE && f.evidence.contains("/dev/shm/.x")).collect();
    assert!(!about.is_empty(), "{:?}", report.findings.iter().map(|f| (&f.rule, &f.evidence)).collect::<Vec<_>>());
}

#[test]
fn a_real_zombie_and_a_thread_that_ends_while_it_is_read_are_left_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    // a real zombie: one thread, which has ended
    write(&root, "/proc/700/stat", stat(700, 'Z'));
    write(
        &root,
        "/proc/700/status",
        "Name:\tx\nState:\tZ (zombie)\nTgid:\t700\nPPid:\t1\nUid:\t1000 1000 1000 1000\nThreads:\t1\n",
    );
    write(&root, "/proc/700/task/700/stat", stat(700, 'Z'));
    // the other thread is gone by the time it is read: nothing of it is left to read
    leader_gone(&root, 900, None);
    let sys = SysRoot::new(&root);
    assert_eq!(scanner::procinfo::read_proc(&sys, 700).expect("read").live_thread, None);
    let report = scan(&root);
    let gone: Vec<_> = report.findings.iter().filter(|f| f.rule == RULE).map(|f| f.evidence.clone()).collect();
    assert!(gone.iter().all(|e| !e.contains("PID 700")), "{gone:?}");
}

/// A real program: python3 ends its main thread with pthread_exit while another thread sleeps.
#[test]
#[allow(clippy::disallowed_methods)] // the test's own program, not one the scanner runs
fn a_real_program_that_ends_its_main_thread_is_read_through_the_other() {
    let Ok(mut child) = std::process::Command::new("python3")
        .args([
            "-c",
            "import ctypes, threading, time\nt = threading.Thread(target=time.sleep, args=(30,))\nt.start()\nctypes.CDLL(None).pthread_exit(None)\n",
        ])
        .spawn()
    else {
        eprintln!("no python3: skipped");
        return;
    };
    let pid = child.id();
    let sys = SysRoot::new("/");
    let mut seen = None;
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if let Some(p) = scanner::procinfo::read_proc(&sys, pid).filter(|p| p.state == 'Z') {
            seen = Some(p);
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let Some(p) = seen else {
        eprintln!("the main thread did not end as a zombie here: skipped");
        return;
    };
    assert!(p.live_thread.is_some_and(|tid| tid != pid), "{p:?}");
    assert!(p.exe.as_deref().is_some_and(|e| e.contains("python")), "{p:?}");
    assert!(p.cmdline.first().is_some_and(|a| a.contains("python")), "{p:?}");
}
