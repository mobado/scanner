//! Fixes from the review of 0.40.41: files larger than the hash limit stay in the baseline and its
//! comparison, a listener's level is worked out once, a bus that does not answer, a deleted binary
//! explained only by its own package, built-in SUID exceptions, a whitelist that cannot be read,
//! the watch that stays shut, and small things. Made-up files in a temporary directory; nothing on
//! the real system is read or changed.

#![allow(clippy::disallowed_methods)] // tests start the program itself

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn sparse(root: &Path, abs: &str, size: u64, mode: u32) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).open(&p).expect("open");
    file.set_len(size).expect("set_len");
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn scan(root: &Path, modules: &[ModuleId], baseline: Option<&Path>) -> scanner::report::Report {
    let opts = ScanOptions {
        modules: modules.to_vec(),
        baseline_compare: baseline.map(Path::to_path_buf),
        ..ScanOptions::default()
    };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn save_baseline(root: &Path, dir: &Path, modules: &[ModuleId]) -> std::path::PathBuf {
    let mut first = scan(root, modules, None);
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    base
}

// ------------------------------------------------------------------ 1: large files stay

#[test]
fn a_70_mb_startup_file_stays_in_the_baseline_and_a_change_in_it_is_seen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    sparse(root, "/etc/pam.d/common-auth", 70 * 1024 * 1024, 0o644);
    let first = scan(root, &[ModuleId::Persistence], None);
    assert!(first.inventory.persistence_files.contains_key("/etc/pam.d/common-auth"), "recorded although it is large");
    assert!(first.inventory.persistence_files["/etc/pam.d/common-auth"].starts_with("partial:"));
    let huge = first
        .findings
        .iter()
        .find(|f| f.rule == "PERS-FILE-HUGE")
        .expect("a large startup file is suspicious in itself");
    assert_eq!(huge.severity, Severity::Medium);
    assert!(huge.evidence.contains("73400320"), "{}", huge.evidence);
    let base = save_baseline(root, dir.path(), &[ModuleId::Persistence]);

    // it grows by a few bytes: the size is part of what is compared
    let file = fs::OpenOptions::new().write(true).open(root.join("etc/pam.d/common-auth")).expect("open");
    file.set_len(70 * 1024 * 1024 + 5).expect("grow");
    let report = scan(root, &[ModuleId::Persistence], Some(&base));
    let changed = report.findings.iter().find(|f| f.rule == "BASE-PERSIST-CHANGED").expect("a change is seen");
    assert_eq!(changed.severity, Severity::High, "{changed:?}");
    // and a new large file is new, as any other
    sparse(root, "/etc/pam.d/other", 70 * 1024 * 1024, 0o644);
    let report = scan(root, &[ModuleId::Persistence], Some(&base));
    assert!(
        report.findings.iter().any(|f| f.rule == "BASE-PERSIST-NEW" && f.evidence.contains("/etc/pam.d/other")),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_small_file_that_turns_large_is_a_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/pam.d/common-auth", "auth required pam_unix.so\n");
    let base = save_baseline(root, dir.path(), &[ModuleId::Persistence]);
    sparse(root, "/etc/pam.d/common-auth", 70 * 1024 * 1024, 0o644);
    let report = scan(root, &[ModuleId::Persistence], Some(&base));
    assert!(report.findings.iter().any(|f| f.rule == "BASE-PERSIST-CHANGED"), "{:?}", report.findings);
}

#[test]
fn a_suid_file_that_grows_to_300_mb_is_a_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/bin/mysuid", "small program");
    fs::set_permissions(root.join("usr/bin/mysuid"), fs::Permissions::from_mode(0o4755)).expect("chmod");
    let base = save_baseline(root, dir.path(), &[ModuleId::FsPerms]);
    sparse(root, "/usr/bin/mysuid", 300 * 1024 * 1024, 0o4755);
    let report = scan(root, &[ModuleId::FsPerms], Some(&base));
    let finding = report.findings.iter().find(|f| f.rule == "BASE-SUID-CHANGED").expect("a finding");
    assert!(finding.severity >= Severity::High, "{finding:?}");
}

#[test]
fn the_content_form_reads_older_baselines() {
    use scanner::content::Content;
    assert_eq!(Content::parse("ab12"), Content::Whole("ab12".into()));
    let partial = Content::Partial { hash_of_first: "cd34".into(), size: 99 };
    assert_eq!(Content::parse(&partial.encode()), partial);
    assert_eq!(Content::parse(&Content::Unreadable.encode()), Content::Unreadable);
}

#[test]
fn a_file_that_cannot_be_read_is_never_counted_as_its_packages() {
    use scanner::pkgverify::owned_paths;
    use std::os::unix::fs::PermissionsExt as _;
    if scanner::sys::is_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: xpkg\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/xpkg.list", "/usr/bin/x\n");
    write(root, "/var/lib/dpkg/info/xpkg.md5sums", "d41d8cd98f00b204e9800998ecf8427e  usr/bin/x\n");
    write(root, "/usr/bin/x", "");
    fs::set_permissions(root.join("usr/bin/x"), fs::Permissions::from_mode(0o000)).expect("chmod");
    let sys = SysRoot::new(root);
    let owned = owned_paths(&sys, &["/usr/bin/x".to_string()]);
    assert!(owned.is_empty(), "unreadable means nothing is known: {owned:?}");
    assert!(sys.take_read_log().unread.iter().any(|p| p.ends_with("/usr/bin/x")));
}

// ------------------------------------------------------------------ 2: interpreters that listen

fn process(root: &Path, pid: u32, uid: u32, exe: &str, cmdline: &str) {
    let name = exe.rsplit('/').next().unwrap_or("p");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} ({name}) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(root, &format!("/proc/{pid}/status"), &format!("Name:\t{name}\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("/proc/{pid}/cmdline"), cmdline);
    write(root, &format!("/proc/{pid}/environ"), "");
    write(root, &format!("/proc/{pid}/maps"), "7f00-7f01 r-xp 0 08:01 1 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
}

fn listening(root: &Path, pid: u32, uid: u32, exe: &str, cmdline: &str, port: u16, inode: u32) {
    let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    write(root, "/proc/net/tcp", &format!("{hdr}   0: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 0 100 0 0 10 0\n"));
    process(root, pid, uid, exe, cmdline);
    let fd = root.join(format!("proc/{pid}/fd/5"));
    fs::create_dir_all(fd.parent().expect("fd folder")).expect("mkdir");
    symlink(format!("socket:[{inode}]"), fd).expect("socket");
}

#[test]
fn an_interpreter_run_by_root_and_open_to_the_network_is_at_least_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: python3\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/python3.list", "/usr/bin/python3\n");
    write(root, "/usr/bin/python3", "python");
    fs::set_permissions(root.join("usr/bin/python3"), fs::Permissions::from_mode(0o755)).expect("chmod");
    // its command line says it is an MCP server, which alone is a lower finding
    listening(root, 120, 0, "/usr/bin/python3", "python3\0/root/x.py\0mcp\0", 8765, 9301);
    let report = scan(root, &[ModuleId::NetProc], None);
    let worst = report
        .findings
        .iter()
        .filter(|f| ["NET-LOCAL-EXPOSED", "NET-BINDSHELL", "NET-LISTEN-UNKNOWN"].contains(&f.rule.as_str()))
        .map(|f| f.severity)
        .max()
        .expect("a finding");
    assert!(worst >= Severity::High, "{:?}", report.findings);
    // the same program run by a normal user is not raised that far
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: python3\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/python3.list", "/usr/bin/python3\n");
    write(root, "/usr/bin/python3", "python");
    listening(root, 121, 1000, "/usr/bin/python3", "python3\0/home/u/x.py\0mcp\0", 8765, 9302);
    let report = scan(root, &[ModuleId::NetProc], None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.severity >= Severity::High && f.module == "net_proc" && f.rule.starts_with("NET-L")),
        "{:?}",
        report.findings
    );
}

// ------------------------------------------------------------------ 3: a bus that does not answer

#[test]
fn a_budget_ends_the_asking_at_the_first_answer_that_does_not_come() {
    use scanner::modules::wallet::Budget;
    let budget = Budget::new(20);
    assert_eq!(budget.limit(10), Some(10), "a question gets its own limit while there is time");
    assert!(budget.limit(30).is_some_and(|secs| secs <= 20), "never more than what is left");
    assert!(!budget.is_over());
    // a question that was not answered in time: nothing more is asked
    budget.give_up();
    assert!(budget.is_over());
    assert_eq!(budget.limit(10), None);
    // a budget that has run out by itself
    let none = Budget::new(0);
    assert!(none.is_over());
    assert_eq!(none.limit(10), None);
}

// ------------------------------------------------------------------ 4: a removal that explains

fn deleted_level(root: &Path) -> Severity {
    let report = scan(root, &[ModuleId::ProcAudit], None);
    report.findings.iter().find(|f| f.rule == "PROC-DELETED").map(|f| f.severity).expect("PROC-DELETED")
}

#[test]
fn a_removal_explains_a_deleted_program_only_if_it_came_after_the_start_and_is_its_package() {
    // a day ago, by the clock of the machine the test runs on (a fixed date goes stale: the process
    // that has run for 3.5 days must have started before it)
    let a_day_ago =
        scanner::clock::local(scanner::clock::now() - std::time::Duration::from_secs(86_400), "%Y-%m-%d %H:%M:%S");
    let removal = format!("{a_day_ago} remove x:amd64 1.0 <none>\n");
    let removal = removal.as_str();
    // after the start (it has run for 3.5 days), and the package has the program's own name
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/log/dpkg.log", removal);
    write(root, "/proc/uptime", "300000.00 1000.00\n");
    process(root, 130, 1000, "/usr/bin/x (deleted)", "x");
    assert!(deleted_level(root) <= Severity::Low);

    // the removal is older than the process: it cannot be why the file is gone
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/log/dpkg.log", removal);
    write(root, "/proc/uptime", "60.00 1000.00\n");
    process(root, 131, 1000, "/usr/bin/x (deleted)", "x");
    assert_eq!(deleted_level(root), Severity::High);

    // a package with a similar name is not the program's package
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/log/dpkg.log", &format!("{a_day_ago} remove xorg:amd64 1.0 <none>\n"));
    write(root, "/proc/uptime", "300000.00 1000.00\n");
    process(root, 132, 1000, "/usr/bin/xterm (deleted)", "xterm");
    assert_eq!(deleted_level(root), Severity::High);
}

// ------------------------------------------------------------------ 5: built-in SUID exceptions

#[test]
fn a_built_in_suid_exception_needs_its_package_and_a_persons_own_does_not() {
    use md5::{Digest, Md5};
    let put = |root: &Path, path: &str, content: &str| {
        write(root, path, content);
        fs::set_permissions(root.join(path.trim_start_matches('/')), fs::Permissions::from_mode(0o4755))
            .expect("chmod");
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // dpkg has records of other packages; chromium's sandbox is in none of them
    write(root, "/var/lib/dpkg/status", "Package: coreutils\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
    put(root, "/usr/lib/chromium/chrome-sandbox", "a copy by hand");
    let report = scan(root, &[ModuleId::FsPerms], None);
    let finding =
        report.findings.iter().find(|f| f.rule == "FS-SUID-UNKNOWN" && f.title.contains("chromium/chrome-sandbox"));
    assert!(
        finding.expect("looked at although the path is built in").severity >= Severity::Medium,
        "{:?}",
        report.findings
    );

    // the package owns it and the content is what it ships: expected
    let sum: String = Md5::digest("a copy by hand".as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(
        root,
        "/var/lib/dpkg/status",
        "Package: coreutils\nStatus: install ok installed\n\nPackage: chromium\nStatus: install ok installed\n",
    );
    write(root, "/var/lib/dpkg/info/chromium.list", "/usr/lib/chromium/chrome-sandbox\n");
    write(root, "/var/lib/dpkg/info/chromium.md5sums", &format!("{sum}  usr/lib/chromium/chrome-sandbox\n"));
    let report = scan(root, &[ModuleId::FsPerms], None);
    assert!(
        !report.findings.iter().any(|f| f.rule == "FS-SUID-UNKNOWN" && f.title.contains("chromium/chrome-sandbox")),
        "{:?}",
        report.findings
    );

    // an entry the person added is trusted as it is, package or not
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: coreutils\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
    put(root, "/usr/local/bin/mytool", "mine");
    let mut cfg = Config::default();
    cfg.allowed_suid.push("/usr/local/bin/mytool".into());
    let opts = ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &cfg, &opts, &|_| {});
    assert!(
        !report.findings.iter().any(|f| f.rule.starts_with("FS-SUID") && f.title.contains("mytool")),
        "{:?}",
        report.findings
    );
}

// ------------------------------------------------------------------ 6: a whitelist that cannot be read

#[test]
fn a_nightly_run_with_a_broken_whitelist_runs_with_the_defaults_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("mkdir");
    let whitelist = dir.path().join("whitelist.toml");
    fs::write(&whitelist, "this is = = not toml [[[\n").expect("write");
    let summary = dir.path().join("state/last-summary");
    let mark = dir.path().join("state/scan-running");
    fs::create_dir_all(dir.path().join("state")).expect("mkdir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_scanner"))
        .args(["--cli", "--no-sudo", "--json", "--no-auto-baseline", "--modules", "persistence", "--root"])
        .arg(&root)
        .arg("--config")
        .arg(&whitelist)
        .arg("--nightly-mark")
        .arg(&mark)
        .arg("--summary-file")
        .arg(&summary)
        .output()
        .expect("run");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    let found = report["findings"].as_array().expect("findings");
    let broken = found.iter().find(|f| f["rule"] == "CFG-WHITELIST-BROKEN").expect("a finding that says why");
    assert_eq!(broken["severity"], "High");
    assert!(!scanner::rules::can_be_hidden("CFG-WHITELIST-BROKEN"));
    // the run finished: its summary is there, and the mark is gone
    assert!(summary.exists() && !mark.exists(), "{out:?}");
    // and a baseline would not be saved after it
    let finding = scanner::watch::broken_whitelist_finding("/etc/scanner/whitelist.toml", "bad");
    assert!(scanner::watch::hold_baseline(&[finding]).is_some());
}

#[test]
fn a_run_that_was_stopped_leaves_a_summary_that_says_failed() {
    use scanner::nightly::{mark_failed, notice, read_summary, write_summary};
    let dir = tempfile::tempdir().expect("tempdir");
    let summary = dir.path().join("last-summary");
    let mark = dir.path().join("scan-running");
    // last night all was well
    let report = run_scan(
        &SysRoot::new(dir.path()),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() },
        &|_| {},
    );
    write_summary(&summary, &report, None).expect("written");
    assert_ne!(read_summary(&summary).expect("read").verdict, "failed");
    assert!(!mark_failed(&summary, &mark).expect("checked"), "a finished run is left as it is");
    // tonight's run began (the mark is made) and did not end
    fs::write(&mark, "2026-12-16 03:00:00\n").expect("mark");
    assert!(mark_failed(&summary, &mark).expect("written"));
    let now = read_summary(&summary).expect("read");
    assert_eq!(now.verdict, "failed");
    let told = notice(&now, jiff::Timestamp::now(), 100_000).expect("a notification");
    assert!(told.title.contains("failed") && told.urgent);
}

// ------------------------------------------------------------------ 7: the watch stays shut

#[test]
fn a_reported_change_is_reported_every_night_until_root_has_seen_it() {
    use scanner::watch::{acknowledge, check, hold_baseline, record, stays_shut, Watched};
    let dir = tempfile::tempdir().expect("tempdir");
    let w = Watched {
        whitelist: dir.path().join("whitelist.toml"),
        whitelist_copy: dir.path().join("state/whitelist-last-night.toml"),
        baseline: dir.path().join("state/baseline.json"),
        baseline_record: dir.path().join("state/baseline-last-night.sha256"),
        guard: |_| None,
    };
    fs::create_dir_all(dir.path().join("state")).expect("mkdir");
    fs::write(&w.whitelist, "ignore_rules = []\n").expect("write");
    fs::write(&w.baseline, "{}").expect("write");
    // the first night leaves its references
    let (found, snapshot) = check(&w);
    assert!(!stays_shut(&found));
    record(&w, &snapshot, None).expect("record");

    // someone changes the whitelist; night after night the run finds it and leaves the references
    fs::write(&w.whitelist, "ignore_rules = [\"NET-REVSHELL\"]\n").expect("write");
    for night in 0..3 {
        let (found, snapshot) = check(&w);
        assert!(found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"), "night {night}: {found:?}");
        assert!(hold_baseline(&found).is_some(), "no baseline is saved on night {night}");
        if stays_shut(&found) {
            continue; // main.rs does not call record here
        }
        record(&w, &snapshot, None).expect("record");
    }
    // root has looked at it: quiet again, and the baseline may be saved again
    acknowledge(&w).expect("acknowledged");
    let (found, _) = check(&w);
    assert!(found.is_empty(), "{found:?}");
    assert!(hold_baseline(&found).is_none());
}

// ------------------------------------------------------------------ 8: small things

#[test]
fn a_new_report_file_is_the_owners_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("report.json");
    scanner::saving::save(&path, b"{}").expect("saved");
    assert_eq!(fs::metadata(&path).expect("meta").permissions().mode() & 0o777, 0o600);
    // an old file keeps the mode it had
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
    scanner::saving::save(&path, b"{ }").expect("saved again");
    assert_eq!(fs::metadata(&path).expect("meta").permissions().mode() & 0o777, 0o640);
}

#[test]
fn the_minimum_severity_cuts_what_is_shown_not_what_is_decided() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("mkdir");
    // a program running from /tmp is High
    write(&root, "/tmp/x", "ELF");
    fs::set_permissions(root.join("tmp/x"), fs::Permissions::from_mode(0o755)).expect("chmod");
    write(&root, "/proc/200/stat", "200 (x) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n");
    write(&root, "/proc/200/status", "Name:\tx\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(&root, "/proc/200/cmdline", "x");
    symlink("/tmp/x", root.join("proc/200/exe")).expect("exe");
    let summary = dir.path().join("last-summary");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_scanner"))
        .args([
            "--cli",
            "--no-sudo",
            "--json",
            "--no-auto-baseline",
            "--modules",
            "proc_audit",
            "--min-severity",
            "critical",
            "--root",
        ])
        .arg(&root)
        .arg("--summary-file")
        .arg(&summary)
        .output()
        .expect("run");
    let shown: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    assert_eq!(shown["findings"].as_array().map(Vec::len), Some(0), "only Critical is shown");
    // but the verdict, the exit code and the summary file know about the High finding
    assert!(out.status.code().is_some_and(|c| c != 0), "exit code {:?}", out.status.code());
    let kept = scanner::nightly::read_summary(&summary).expect("summary");
    assert!(kept.high > 0, "{kept:?}");
    // the library gives the same cut
    let report = run_scan(
        &SysRoot::new(&root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() },
        &|_| {},
    );
    assert!(report.summary.high > 0);
    assert_eq!(report.at_least(Severity::Critical).findings.len(), 0);
    assert!(report.summary.high > 0, "the report itself is not cut");
}
