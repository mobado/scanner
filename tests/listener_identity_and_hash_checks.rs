//! Fixes from the review of 0.40.40: only the scanner's own process is left out, a listener is
//! known by its program and its reach, the built-in ports belong to packaged programs, deleted
//! programs, the strongest judgement of a listener, hashes read in part, and unreadable files.
//! Made-up files in a temporary directory; nothing on the real system is read or changed.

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

fn program(root: &Path, abs: &str, content: &str) {
    write(root, abs, content);
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn process(root: &Path, pid: u32, uid: u32, exe: &str, cmdline: &str, environ: &str) {
    let name = exe.rsplit('/').next().unwrap_or("p");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} ({name}) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(root, &format!("/proc/{pid}/status"), &format!("Name:\t{name}\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("/proc/{pid}/cmdline"), cmdline);
    write(root, &format!("/proc/{pid}/environ"), environ);
    write(root, &format!("/proc/{pid}/maps"), "7f00-7f01 r-xp 0 08:01 1 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    let _ = fs::remove_file(root.join(format!("proc/{pid}/exe")));
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
}

/// A process that listens on `addr_hex`:`port`, as /proc/net/tcp shows it.
fn listener(root: &Path, pid: u32, exe: &str, addr_hex: &str, port: u16, inode: u32) {
    let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    write(
        root,
        "/proc/net/tcp",
        &format!("{hdr}   0: {addr_hex}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0\n"),
    );
    process(root, pid, 1000, exe, exe.rsplit('/').next().unwrap_or("p"), "");
    let fd = root.join(format!("proc/{pid}/fd/5"));
    fs::create_dir_all(fd.parent().expect("fd folder")).expect("mkdir");
    let _ = fs::remove_file(&fd);
    symlink(format!("socket:[{inode}]"), fd).expect("socket");
}

fn scan(root: &Path, modules: &[ModuleId], baseline: Option<&Path>) -> scanner::report::Report {
    let opts = ScanOptions {
        modules: modules.to_vec(),
        baseline_compare: baseline.map(Path::to_path_buf),
        ..ScanOptions::default()
    };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn dpkg_with(root: &Path, package: &str, listed: &str, content: &str) {
    use md5::{Digest, Md5};
    let sum: String = Md5::digest(content.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/status", &format!("Package: {package}\nStatus: install ok installed\n"));
    write(root, &format!("/var/lib/dpkg/info/{package}.list"), &format!("{listed}\n"));
    write(
        root,
        &format!("/var/lib/dpkg/info/{package}.md5sums"),
        &format!("{sum}  {}\n", listed.trim_start_matches('/')),
    );
}

// ------------------------------------------------------------------ 1: only the own process

#[test]
fn a_process_running_the_scanners_program_with_a_preload_is_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 900, 1000, "/usr/bin/scanner", "scanner", "LD_PRELOAD=/home/u/x.so\0");
    let report = scan(root, &[ModuleId::ProcAudit], None);
    assert!(report.findings.iter().any(|f| f.rule == "PROC-LD-PRELOAD"), "{:?}", report.findings);
}

#[test]
fn the_window_running_the_same_program_is_no_false_alarm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 901, 1000, "/usr/bin/scanner", "scanner", "PATH=/usr/bin\0LANG=sv_SE.UTF-8\0");
    let report = scan(root, &[ModuleId::ProcAudit, ModuleId::NetProc], None);
    assert!(
        report.findings.iter().all(|f| !f.module.starts_with("proc_audit") || f.severity < Severity::Medium),
        "{:?}",
        report.findings
    );
}

// ------------------------------------------------------------------ 2: listeners

#[test]
fn a_port_that_changed_program_and_reach_is_new_since_the_baseline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "cups-daemon", "/usr/sbin/cupsd", "cupsd");
    program(root, "/usr/sbin/cupsd", "cupsd");
    // the baseline: CUPS on 127.0.0.1:631
    listener(root, 70, "/usr/sbin/cupsd", "0100007F", 631, 8001);
    let mut first = scan(root, &[ModuleId::NetProc], None);
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    // now: another program on 0.0.0.0:631
    fs::remove_dir_all(root.join("proc/70")).expect("rm");
    program(root, "/opt/x/bd", "backdoor");
    listener(root, 71, "/opt/x/bd", "00000000", 631, 8002);
    let report = scan(root, &[ModuleId::NetProc], Some(&base));
    assert!(report.findings.iter().any(|f| f.rule == "BASE-LISTEN-NEW"), "{:?}", report.findings);
}

#[test]
fn the_same_program_that_became_reachable_is_new_too_and_unchanged_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "mydaemon", "/usr/bin/mydaemon", "mydaemon");
    program(root, "/usr/bin/mydaemon", "mydaemon");
    listener(root, 70, "/usr/bin/mydaemon", "0100007F", 9090, 8001);
    let mut first = scan(root, &[ModuleId::NetProc], None);
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    // unchanged: nothing new
    let same = scan(root, &[ModuleId::NetProc], Some(&base));
    assert!(!same.findings.iter().any(|f| f.rule == "BASE-LISTEN-NEW"), "{:?}", same.findings);
    // the same program, now on every address
    listener(root, 70, "/usr/bin/mydaemon", "00000000", 9090, 8001);
    let wider = scan(root, &[ModuleId::NetProc], Some(&base));
    assert!(wider.findings.iter().any(|f| f.rule == "BASE-LISTEN-NEW"), "{:?}", wider.findings);
}

#[test]
fn an_older_baseline_without_a_path_knows_only_installed_programs_of_that_name() {
    use scanner::baseline::{listener_known, ListenerKey};
    let old = |exe: &str| ListenerKey {
        proto: "tcp".into(),
        port: 631,
        process: "cupsd".into(),
        exe: exe.into(),
        reach: String::new(),
    };
    let now = |exe: &str, reach: &str| ListenerKey {
        proto: "tcp".into(),
        port: 631,
        process: "cupsd".into(),
        exe: exe.into(),
        reach: reach.into(),
    };
    assert!(listener_known(&[old("")], &now("/usr/sbin/cupsd", "reachable")));
    assert!(
        !listener_known(&[old("")], &now("/opt/x/cupsd", "reachable")),
        "a program outside /usr is not known by its name"
    );
    assert!(!listener_known(&[old("/usr/sbin/cupsd")], &now("/opt/x/bd", "reachable")));
    assert!(!listener_known(
        &[ListenerKey { reach: "local".into(), ..old("/usr/sbin/cupsd") }],
        &now("/usr/sbin/cupsd", "reachable")
    ));
}

#[test]
fn a_home_program_on_a_built_in_port_is_unknown_and_a_packaged_one_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "systemd", "/usr/lib/systemd/systemd-resolved", "resolved");
    program(root, "/home/u/x", "not a package");
    listener(root, 80, "/home/u/x", "00000000", 5355, 9001);
    let report = scan(root, &[ModuleId::NetProc], None);
    assert!(report.findings.iter().any(|f| f.rule == "NET-LISTEN-UNKNOWN"), "{:?}", report.findings);
    // a port the person added holds for every program
    let mut cfg = Config::default();
    cfg.allowed_listen_ports.push("tcp/40123".into());
    listener(root, 81, "/home/u/x", "00000000", 40123, 9002);
    fs::remove_dir_all(root.join("proc/80")).expect("rm");
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &cfg, &opts, &|_| {});
    assert!(!report.findings.iter().any(|f| f.rule == "NET-LISTEN-UNKNOWN"), "{:?}", report.findings);
}

// ------------------------------------------------------------------ 3: deleted programs

fn deleted_finding(root: &Path) -> Severity {
    let report = scan(root, &[ModuleId::ProcAudit], None);
    report.findings.iter().find(|f| f.rule == "PROC-DELETED").map(|f| f.severity).expect("PROC-DELETED")
}

#[test]
fn a_deleted_system_program_is_high_unless_a_package_explains_it() {
    // nothing is in its place and no package is known: High
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 90, 1000, "/usr/bin/x (deleted)", "x", "");
    assert_eq!(deleted_finding(root), Severity::High);

    // under /usr/local no package is ever the explanation
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 91, 1000, "/usr/local/bin/x (deleted)", "x", "");
    assert_eq!(deleted_finding(root), Severity::High);

    // replaced by an upgrade: the file is there again and a package owns it
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "xpkg", "/usr/bin/x", "new x");
    program(root, "/usr/bin/x", "new x");
    process(root, 92, 1000, "/usr/bin/x (deleted)", "x", "");
    assert!(deleted_finding(root) <= Severity::Low);

    // its package was removed, as the dpkg log says
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // a day ago by this machine's clock: a fixed date goes stale (the process has run for 3.5 days)
    let a_day_ago =
        scanner::clock::local(scanner::clock::now() - std::time::Duration::from_secs(86_400), "%Y-%m-%d %H:%M:%S");
    write(root, "/var/log/dpkg.log", &format!("{a_day_ago} remove x:amd64 1.0 <none>\n"));
    // the process has run for two days and a half: the removal came after it started
    write(root, "/proc/uptime", "300000.00 1000.00\n");
    process(root, 93, 1000, "/usr/bin/x (deleted)", "x", "");
    assert!(deleted_finding(root) <= Severity::Low);
}

// ------------------------------------------------------------------ 4: the strongest judgement

#[test]
fn a_command_line_never_lowers_what_an_unpackaged_listener_gets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "other", "/usr/bin/other", "other");
    program(root, "/home/u/x", "not a package");
    listener(root, 95, "/home/u/x", "00000000", 7860, 9101);
    // the program says it is an AI server: that alone is a Medium finding
    write(root, "/proc/95/cmdline", "x\0--name\0gradio\0");
    let report = scan(root, &[ModuleId::NetProc], None);
    let worst = report
        .findings
        .iter()
        .filter(|f| f.rule == "NET-LOCAL-EXPOSED" || f.rule == "NET-LISTEN-UNKNOWN")
        .map(|f| f.severity)
        .max()
        .expect("a finding");
    assert_eq!(worst, Severity::High, "{:?}", report.findings);
    assert!(
        report.findings.iter().any(|f| f.rule == "NET-LOCAL-EXPOSED" && f.severity == Severity::High),
        "{:?}",
        report.findings
    );
}

// ------------------------------------------------------------------ 5: hashes read in part

#[test]
fn a_hash_of_the_first_part_of_a_file_is_not_the_hash_of_the_file() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let data: Vec<u8> = (0..20 * 1024 * 1024u32).map(|n| (n % 251) as u8).collect();
    fs::write(root.join("big.bin"), &data).expect("write");
    let sys = SysRoot::new(root);
    let path = root.join("big.bin");
    let whole_hash: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    let part_hash: String = Sha256::digest(&data[..16 * 1024 * 1024]).iter().map(|b| format!("{b:02x}")).collect();

    // first with a limit of 16 MiB: a part, and it says so
    let (first, whole) = sys.sha256_real_part(&path, 16 * 1024 * 1024).expect("hash");
    assert!(!whole);
    assert_eq!(first, part_hash);
    assert_eq!(sys.sha256_real(&path, 16 * 1024 * 1024), None, "a part is not passed on as the file's hash");
    // then with 512 MiB: the whole file, not the cached part
    let (second, whole) = sys.sha256_real_part(&path, 512 * 1024 * 1024).expect("hash");
    assert!(whole);
    assert_eq!(second, whole_hash);
    assert_eq!(sys.sha256_real(&path, 512 * 1024 * 1024).as_deref(), Some(whole_hash.as_str()));
}

// ------------------------------------------------------------------ 6: unreadable files

#[test]
fn a_file_that_cannot_be_read_is_neither_owned_nor_changed() {
    use scanner::pkgverify::{verify_paths, Verdict};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "xpkg", "/usr/bin/x", "x as shipped");
    write(root, "/var/lib/dpkg/info/xpkg.md5sums", &{
        use md5::{Digest, Md5};
        let sum = |t: &str| -> String { Md5::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() };
        format!(
            "{}  usr/bin/x\n{}  usr/bin/y\n{}  usr/bin/z\n",
            sum("x as shipped"),
            sum("y as shipped"),
            sum("z as shipped")
        )
    });
    program(root, "/usr/bin/x", "x as shipped");
    program(root, "/usr/bin/y", "y was changed");
    program(root, "/usr/bin/z", "z as shipped");
    fs::set_permissions(root.join("usr/bin/z"), fs::Permissions::from_mode(0o000)).expect("chmod");
    let sys = SysRoot::new(root);
    let paths: Vec<String> = ["/usr/bin/x", "/usr/bin/y", "/usr/bin/z"].iter().map(|p| p.to_string()).collect();
    let verdicts = verify_paths(&sys, &paths, std::time::SystemTime::UNIX_EPOCH);
    assert!(
        matches!(verdicts["/usr/bin/x"], Verdict::MatchesButNoUpgrade { .. } | Verdict::Upgraded { .. }),
        "{:?}",
        verdicts["/usr/bin/x"]
    );
    assert!(matches!(verdicts["/usr/bin/y"], Verdict::Differs { .. }));
    // as root the file could still be read: the check is only meaningful for another user
    if !scanner::sys::is_root() {
        assert!(matches!(verdicts["/usr/bin/z"], Verdict::Unreadable { .. }), "{:?}", verdicts["/usr/bin/z"]);
        let mut col = scanner::modules::Collector::default();
        scanner::pkgverify::gap_unreadable(&mut col, "test", &verdicts);
        assert!(col.notes.iter().any(|n| n.contains("NOT CHECKED") && n.contains("/usr/bin/z")), "{:?}", col.notes);
    }
}

#[test]
fn lynis_counts_as_run_only_with_exit_0() {
    use scanner::external_tools::{tool_completed, CmdOutput, Tool};
    let out = |status: Option<i32>, timed_out: bool| CmdOutput {
        status,
        stdout: String::new(),
        stderr: String::new(),
        timed_out,
        cut: false,
        unfinished: false,
    };
    assert!(tool_completed(Tool::Lynis, &out(Some(0), false)));
    assert!(!tool_completed(Tool::Lynis, &out(Some(2), false)), "2 is debsums' way of saying it found something");
    assert!(!tool_completed(Tool::Lynis, &out(Some(1), false)));
    assert!(!tool_completed(Tool::Lynis, &out(Some(0), true)), "stopped by the time limit");
    assert!(!tool_completed(Tool::Lynis, &out(None, false)));
    assert!(tool_completed(Tool::Debsums, &out(Some(2), false)));
}

/// Is a new random (high) port of a program that listened at baseline time reported? The program
/// listens on `before` (address in hex, port) when the baseline is made, and on `after` now.
fn new_random_port(exe: &str, package: &str, before: (&str, u16), after: (&str, u16)) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let name = exe.rsplit('/').next().unwrap_or("p");
    dpkg_with(root, package, exe, name);
    program(root, exe, name);
    listener(root, 70, exe, before.0, before.1, 8001);
    let mut first = scan(root, &[ModuleId::NetProc], None);
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    listener(root, 70, exe, after.0, after.1, 8002);
    let report = scan(root, &[ModuleId::NetProc], Some(&base));
    report.findings.iter().any(|f| f.rule == "BASE-LISTEN-NEW")
}

#[test]
fn a_random_port_is_known_only_for_a_program_that_runs_no_code_of_anyones_choosing_and_no_wider() {
    // KDE Connect picks a random port at every start: not new
    assert!(!new_random_port("/usr/bin/kdeconnectd", "kdeconnect", ("00000000", 40000), ("00000000", 45000)));
    // python3 runs whatever it is given: its program file says nothing about what listens
    assert!(new_random_port("/usr/bin/python3.13", "python3.13-minimal", ("0100007F", 40000), ("0100007F", 45000)));
    assert!(new_random_port("/usr/bin/python3.13", "python3.13-minimal", ("00000000", 40000), ("00000000", 45000)));
    // a program of no list: a new random port as reachable as before is not new ...
    assert!(!new_random_port("/usr/bin/mydaemon", "mydaemon", ("00000000", 40000), ("00000000", 45000)));
    assert!(!new_random_port("/usr/bin/mydaemon", "mydaemon", ("00000000", 40000), ("0100007F", 45000)));
    // ... but one that listened only on this computer and now listens on the network is
    assert!(new_random_port("/usr/bin/mydaemon", "mydaemon", ("0100007F", 40000), ("00000000", 45000)));
}
