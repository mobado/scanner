//! A process's command line is kept up to a limit (64 KiB, 1,000 arguments), and all processes
//! together up to a budget: thousands of processes with megabytes of arguments each must not fill
//! the memory of the nightly service. Secrets are hidden before anything is cut, two long command
//! lines stay apart, and a cut is a finding of its own. The processes are made up in a folder.

use scanner::config::Config;
use scanner::procinfo::snapshot;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// A process with the command line `args` (NUL between them).
fn process(root: &Path, pid: u32, args: &[String]) {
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
}

/// The limits as documented (docs/CHECKS.md, PROC-CMDLINE-CUT): written out here, so that a change
/// of the constants in the code shows as a failing test.
const CMDLINE_BYTES: usize = 64 * 1024;
const CMDLINE_ARGS: usize = 1000;
const CMDLINE_TOTAL: usize = 32 * 1024 * 1024;

fn kept_bytes(args: &[String]) -> usize {
    args.iter().map(|a| a.len() + 1).sum()
}

#[test]
fn long_command_lines_are_cut_after_their_secrets_are_hidden_and_stay_apart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let filler = "x".repeat(200 * 1024);
    // the two differ only at their very end
    process(root, 400, &["/usr/bin/app".into(), filler.clone(), "first".into()]);
    process(root, 401, &["/usr/bin/app".into(), filler.clone(), "second".into()]);
    // a secret with spaces whose value is cut in two by the limit, and one far past it
    let before = "y".repeat(CMDLINE_BYTES - 40);
    process(
        root,
        402,
        &[
            "/usr/bin/app".into(),
            before,
            "--password".into(),
            "TOPSECRET with spaces 1234567890 1234567890".into(),
            filler.clone(),
            "--token".into(),
            "FARSECRET with spaces".into(),
        ],
    );
    // many short arguments
    let many: Vec<String> =
        std::iter::once("/usr/bin/app".to_string()).chain((0..5000).map(|n| format!("a{n}"))).collect();
    process(root, 403, &many);
    // a short one is kept as it is
    process(root, 404, &["/usr/bin/app".into(), "-v".into()]);

    let procs = snapshot(&SysRoot::new(root));
    let of = |pid: u32| procs.iter().find(|p| p.pid == pid).expect("process");
    for pid in [400, 401, 402, 403] {
        let p = of(pid);
        // the limit, and one more argument that says what was cut
        assert!(kept_bytes(&p.cmdline) <= CMDLINE_BYTES + 200, "PID {pid}: {} bytes", kept_bytes(&p.cmdline));
        assert!(p.cmdline.len() <= CMDLINE_ARGS + 1, "PID {pid}: {} arguments", p.cmdline.len());
        assert!(p.cmdline_cut.is_some(), "PID {pid}");
        assert!(p.cmdline.last().is_some_and(|a| a.contains("[cut: ")), "PID {pid}");
    }
    assert_ne!(of(400).cmdline_str(), of(401).cmdline_str(), "two different command lines must stay apart");
    let cut = of(402).cmdline_str();
    assert!(!cut.contains("TOPSEC") && !cut.contains("FARSEC"), "{}", &cut[cut.len() - 300..]);
    assert_eq!(of(404).cmdline, ["/usr/bin/app", "-v"]);
    assert!(of(404).cmdline_cut.is_none());

    // in a scan: one finding names the processes that were cut, and no secret is in the report
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "PROC-CMDLINE-CUT").collect();
    assert_eq!(found.len(), 1, "{found:?}");
    for pid in ["400", "401", "402", "403"] {
        assert!(found[0].evidence.contains(&format!("PID {pid} ")), "{}", found[0].evidence);
    }
    // and it says that what was cut was not judged
    assert!(found[0].evidence.contains("The rest of each command line was not judged."), "{}", found[0].evidence);
    assert!(found[0].description.contains("not judged by any check"), "{}", found[0].description);
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("TOPSEC") && !json.contains("FARSEC"), "a secret is in the report");
}

#[test]
fn all_processes_together_keep_no_more_than_the_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let filler = "z".repeat(CMDLINE_BYTES);
    for pid in 1000..1000 + 700 {
        process(root, pid, &["/usr/bin/app".into(), filler.clone(), pid.to_string()]);
    }
    let procs = snapshot(&SysRoot::new(root));
    assert_eq!(procs.len(), 700);
    let all: usize = procs.iter().map(|p| kept_bytes(&p.cmdline)).sum();
    assert!(all <= CMDLINE_TOTAL + 700 * 2048, "{all} bytes kept");
    // each still tells which process it is, and they stay apart
    let lines: std::collections::BTreeSet<String> = procs.iter().map(|p| p.cmdline_str()).collect();
    assert_eq!(lines.len(), 700);
}
