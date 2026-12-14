//! A process that runs another program is not the one that was read, and the tools the scanner runs
//! do not inherit what could change their answers. Made-up files in a temporary folder.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::procinfo::read_proc;
use scanner::SysRoot;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

#[test]
fn a_process_that_runs_another_program_is_not_the_same_process() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/99/stat", "99 (y) S 1 99 99 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7000 0 0\n");
    write(root, "/proc/99/status", "Name:\ty\nTgid:\t99\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nTracerPid:\t0\n");
    write(root, "/usr/bin/first", "#!/bin/sh\n");
    write(root, "/usr/bin/second", "#!/bin/sh\necho other\n");
    symlink("/usr/bin/first", root.join("proc/99/exe")).expect("link");
    let sys = SysRoot::new(root);
    let process = read_proc(&sys, 99).expect("process");
    assert!(process.exe_id.is_some() && process.is_still_there(&sys));
    // execve(): the same process id and start time, another program file
    fs::remove_file(root.join("proc/99/exe")).expect("replace the link");
    symlink("/usr/bin/second", root.join("proc/99/exe")).expect("link");
    assert!(!process.is_still_there(&sys), "another program file is not the process that was read");
}

#[test]
fn a_tool_run_by_the_scanner_does_not_see_the_callers_environment() {
    std::env::set_var("PERL5OPT", "-MX");
    std::env::set_var("BASH_ENV", "/nonexistent");
    let out = scanner::external_tools::run_capture(
        Path::new("/bin/sh"),
        &["-c", "echo \"[$PERL5OPT][$BASH_ENV][$LC_ALL]\""],
        10,
    )
    .expect("run");
    assert_eq!(out.stdout.trim(), "[][][C]");
}

#[test]
fn a_packed_apt_log_is_unpacked_without_apts_helper() {
    use scanner::modules::persistence::packages::explained_by_apt;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/info/demo.md5sums", "0  usr/bin/demo\n");
    // the run that installed it, in the older, packed log
    let now = std::process::Command::new("date").arg("+%Y-%m-%d  %H:%M:%S").output().expect("date");
    let now = String::from_utf8_lossy(&now.stdout).trim().to_string();
    let log = format!("Start-Date: {now}\nCommandline: apt install demo\nInstall: demo:amd64 (1)\nEnd-Date: {now}\n");
    write(root, "/var/log/apt/history.log", "");
    write(root, "/var/log/apt/history.log.1", &log);
    let packed =
        std::process::Command::new("/usr/bin/gzip").arg(root.join("var/log/apt/history.log.1")).status().expect("gzip");
    assert!(packed.success() && root.join("var/log/apt/history.log.1.gz").exists());
    let since = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    let explained = explained_by_apt(&SysRoot::new(root), since, &[("demo".to_string(), "1".to_string())]);
    assert!(explained.contains("demo"), "the packed log was read: {explained:?}");
}
