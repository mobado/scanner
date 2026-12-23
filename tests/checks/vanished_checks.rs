//! A downloaded program run as a normal user that deleted its own file, took another name, holds a
//! port on this computer so that only one copy runs, and connects home. Nothing starts it again.
//! Made up in a temporary folder, with documentation addresses.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::{Report, VerdictLevel};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const PROGRAM: &str = "/home/anna/Downloads/0f1e2d3c4b5a.elf";
/// 203.0.113.7 port 18129, as /proc/net/tcp writes it.
const HOME: &str = "077100CB:46D1";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    symlink(target, p).expect("link");
}

fn process(root: &Path, pid: u32, exe: &str, cmdline: &str, sockets: &[u64]) {
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (x) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), "Name:\tx\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, &format!("{base}/cmdline"), format!("{}\0", cmdline.replace(' ', "\0")));
    link(root, &format!("{base}/exe"), exe);
    for (n, inode) in sockets.iter().enumerate() {
        link(root, &format!("{base}/fd/{}", n + 3), &format!("socket:[{inode}]"));
    }
}

/// /proc/net/tcp with lines of (local, remote, state, inode).
fn sockets(root: &Path, lines: &[(&str, &str, &str, u64)]) {
    let table: String = lines.iter().enumerate().map(|(n, (local, remote, state, inode))| format!("   {n}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 2 0 0\n")).collect();
    write(root, "/proc/net/tcp", format!("header\n{table}"));
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
    fs::create_dir_all(root.join("home/anna/Downloads")).expect("downloads");
    sockets(root, &[]);
}

/// The program as it runs: the lock port first, then the connection home.
fn infect(root: &Path) {
    process(root, 4656, &format!("{PROGRAM} (deleted)"), "scanbot --quiet", &[901, 902]);
    // 127.0.0.1:18129 listening, and 192.0.2.10:40000 connected to the other computer
    sockets(root, &[("0100007F:46D1", "00000000:0000", "0A", 901), ("0A0200C0:9C40", HOME, "01", 902)]);
}

fn scan_with(root: &Path, baseline: Option<PathBuf>) -> Report {
    let modules = vec![ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::Persistence];
    let opts = ScanOptions { modules, baseline_compare: baseline, ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn about<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

#[test]
fn a_program_that_removed_itself_and_calls_home_is_one_critical_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let baseline = dir.path().join("baseline.json");
    Baseline::from_report(&scan_with(&root, None)).save(&baseline).expect("save");
    infect(&root);
    let report = scan_with(&root, Some(baseline));

    let linked = about(&report, "CORR-SAME-PROGRAM");
    assert_eq!(linked.len(), 1, "{:#?}", report.findings);
    let linked = linked[0];
    assert_eq!(linked.severity, Severity::Critical);
    assert_eq!(linked.title, format!("Several signs point to the same program: {PROGRAM}"));
    for part in [
        "cmdline=\"scanbot --quiet\"",
        "on the network: connects to 203.0.113.7 port 18129",
        "on this computer only: listens on tcp port 18129",
        &format!("linked: PID 4656 removed the file it was started from: {PROGRAM}"),
        "context: PID 4656 calls itself \"scanbot\", which is not the name of its program file",
    ] {
        assert!(linked.evidence.contains(part), "{part}\n{}", linked.evidence);
    }
    // everything else about the program is listed under it, nothing next to it
    let beside: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            f.rule != "CORR-SAME-PROGRAM"
                && f.part_of.is_none()
                && f.severity > Severity::Info
                && f.rule != "NET-NO-FIREWALL"
        })
        .collect();
    assert!(beside.is_empty(), "{beside:#?}");
    for rule in ["NET-DELETED-SOCKET", "PROC-DELETED", "BASE-LISTEN-NEW", "NET-OUTBOUND-UNUSUAL", "PROC-HOME-EXE"] {
        assert!(
            about(&report, rule).iter().any(|f| f.part_of.as_deref() == Some(linked.title.as_str())),
            "{rule}: {:#?}",
            report.findings
        );
    }
    // the connection home is in the Critical finding about the sockets, before the lock port
    let socket = about(&report, "NET-DELETED-SOCKET")[0];
    let home = socket.evidence.find("→ 203.0.113.7:18129").unwrap_or_else(|| panic!("{}", socket.evidence));
    assert!(home < socket.evidence.find("listening on 127.0.0.1:18129").expect("lock"), "{}", socket.evidence);
    assert_eq!(about(&report, "NET-OUTBOUND-UNUSUAL")[0].severity, Severity::High);
    assert_eq!(report.verdict().level, VerdictLevel::Alarm);
}

#[test]
fn updates_and_programs_that_stay_on_this_computer_are_not_linked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // only a port on this computer
    process(root, 10, &format!("{PROGRAM} (deleted)"), PROGRAM, &[911]);
    sockets(root, &[("0100007F:46D1", "00000000:0000", "0A", 911)]);
    assert!(about(&scan_with(root, None), "CORR-SAME-PROGRAM").is_empty());
    // replaced by a newer build at the same path
    write(root, PROGRAM, "\x7fELF new");
    infect(root);
    let report = scan_with(root, None);
    assert!(about(&report, "CORR-SAME-PROGRAM").is_empty(), "{:#?}", report.findings);
    assert_eq!(about(&report, "NET-OUTBOUND-UNUSUAL")[0].severity, Severity::Medium);
    // a program that updates itself leaves another version next to what is gone: next to the old
    // file, or next to the folder that went with it
    fs::remove_dir_all(root.join("proc/4656")).expect("remove");
    write(root, "/home/anna/.local/share/tool/versions/2.1.10", "\x7fELF");
    write(root, "/home/anna/.local/share/app/app-1.3/tool", "\x7fELF");
    for old in [
        "/home/anna/.local/share/tool/versions/2.1.9",
        "/home/anna/.local/share/app/app-1.2/tool",
        "/home/anna/.local/share/app/app-1.2/bin/tool",
    ] {
        process(root, 4656, &format!("{old} (deleted)"), "tool", &[901, 902]);
        sockets(root, &[("0A0200C0:9C40", HOME, "01", 902)]);
        assert!(about(&scan_with(root, None), "CORR-SAME-PROGRAM").is_empty(), "{old}");
        fs::remove_dir_all(root.join("proc/4656")).expect("remove");
    }
}

/// As `process`, with a parent, and without sockets unless given.
fn child(root: &Path, pid: u32, ppid: u32, exe: &str, sockets: &[u64]) {
    process(root, pid, exe, exe.trim_end_matches(" (deleted)"), sockets);
    write(
        root,
        &format!("/proc/{pid}/stat"),
        format!("{pid} (x) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("/proc/{pid}/status"), format!("Name:\tx\nPPid:\t{ppid}\nUid:\t1000 1000 1000 1000\n"));
}

/// As seen with a real sample (Prometei): it drops a program into the home folder, starts it through
/// a shell and deletes its own file; only what it dropped is on the network.
#[test]
fn what_a_program_that_removed_itself_dropped_and_started_is_linked() {
    let dropped = "/home/anna/crashed.dump";
    for (shell, program, expected) in [
        (true, dropped, 1),
        (false, dropped, 1),
        // installed into a folder of its own: an installer that cleans up after itself does that
        (true, "/home/anna/.local/share/tool/bin/tool", 0),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(root, "/var/lib/dpkg/info/dash.list", "/usr/bin/dash\n");
        write(root, "/usr/bin/dash", "\x7fELF dash");
        write(root, program, "\x7fELF dropped");
        child(root, 100, 1, &format!("{PROGRAM} (deleted)"), &[]);
        if shell {
            child(root, 101, 100, "/usr/bin/dash", &[]);
        }
        child(root, 102, if shell { 101 } else { 100 }, program, &[902]);
        sockets(root, &[("0A0200C0:9C40", HOME, "02", 902)]);
        let report = scan_with(root, None);
        let linked = about(&report, "CORR-SAME-PROGRAM");
        assert_eq!(linked.len(), expected, "{program}: {:#?}", report.findings);
        let Some(linked) = linked.first() else { continue };
        assert_eq!(linked.severity, Severity::Critical);
        assert_eq!(linked.title, format!("Several signs point to the same program: {program}"));
        let line =
            format!("linked: PID 102 was started by PID 100, which removed the file it was started from: {PROGRAM}");
        assert!(linked.evidence.contains(&line), "{}", linked.evidence);
        assert!(linked.description.contains("drops a second program"), "{}", linked.description);
        // what is reported about the deleted program is listed under it
        assert!(
            about(&report, "PROC-DELETED").iter().all(|f| f.part_of.as_deref() == Some(linked.title.as_str())),
            "{:#?}",
            report.findings
        );
    }
}

/// As seen with a real sample (Prometei) in the offline lab before it reached the network: what it
/// dropped is packed with UPX, and that is enough without a connection.
#[test]
fn a_packed_program_dropped_by_one_that_removed_itself_needs_no_network() {
    let dropped = "/home/anna/crashed.dump";
    let packed = |upx: bool| {
        let mut bytes = b"\x7fELF".to_vec();
        bytes.resize(20_000, 7);
        if upx {
            bytes[236..240].copy_from_slice(b"UPX!");
        }
        bytes
    };
    for (upx, starter_removed, program, expected) in [
        (true, true, dropped, 1),
        // not packed, a starter still on disk, and installed into a folder of its own
        (false, true, dropped, 0),
        (true, false, dropped, 0),
        (true, true, "/home/anna/.local/share/tool/bin/tool", 0),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(root, program, packed(upx));
        if starter_removed {
            child(root, 100, 1, &format!("{PROGRAM} (deleted)"), &[]);
        } else {
            write(root, PROGRAM, "\x7fELF starter");
            child(root, 100, 1, PROGRAM, &[]);
        }
        child(root, 102, 100, program, &[]);
        let report = scan_with(root, None);
        let linked = about(&report, "CORR-SAME-PROGRAM");
        assert_eq!(linked.len(), expected, "{upx} {starter_removed} {program}: {:#?}", report.findings);
        let Some(linked) = linked.first() else { continue };
        assert_eq!(linked.severity, Severity::Critical);
        assert!(
            linked
                .evidence
                .contains("linked: PID 102 was started by PID 100, which removed the file it was started from"),
            "{}",
            linked.evidence
        );
        assert!(
            linked.description.contains("packed with UPX") && !linked.description.contains("is on the network"),
            "{}",
            linked.description
        );
    }
}

/// As seen with a real sample (Gafgyt): it stays where it was started from, but clears its name and
/// command line before it connects home.
#[test]
fn a_program_that_wiped_its_name_and_calls_home_is_linked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    write(root, PROGRAM, "\x7fELF");
    process(root, 4656, PROGRAM, "", &[902]);
    write(root, "/proc/4656/stat", "4656 () S 1 4656 4656 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n");
    write(root, "/proc/4656/status", "Name:\t\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, "/proc/4656/cmdline", "\0\0\0");
    // requested, not answered
    sockets(root, &[("0A0200C0:9C40", HOME, "02", 902)]);
    let report = scan_with(root, None);
    let erased = about(&report, "NET-NAME-ERASED");
    assert_eq!(erased.len(), 1, "{:#?}", report.findings);
    assert_eq!(erased[0].severity, Severity::High);
    let linked = about(&report, "CORR-SAME-PROGRAM");
    assert_eq!(linked.len(), 1, "{:#?}", report.findings);
    assert_eq!(linked[0].severity, Severity::Critical);
    assert!(linked[0].evidence.contains("linked: PID 4656 wiped its name and command line"), "{}", linked[0].evidence);
    assert!(linked[0].description.contains("erased its own name"), "{}", linked[0].description);
    assert_eq!(erased[0].part_of.as_deref(), Some(linked[0].title.as_str()));
    // an empty command line alone, or an empty name alone, is not enough
    write(root, "/proc/4656/stat", "4656 (tool) S 1 4656 4656 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n");
    write(root, "/proc/4656/status", "Name:\ttool\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    let report = scan_with(root, None);
    assert!(
        about(&report, "NET-NAME-ERASED").is_empty() && about(&report, "CORR-SAME-PROGRAM").is_empty(),
        "{:#?}",
        report.findings
    );
}

/// As seen with a real sample (Tsunami): run from the download folder, it claims in its command line
/// to be /usr/bin/sshd, and connects home.
#[test]
fn a_download_that_calls_itself_a_system_program_and_calls_home_is_linked() {
    let installed_tool = "/home/anna/.local/share/tool/bin/tool";
    for (program, called, expected) in [
        (PROGRAM, "/usr/bin/sshd", 1),
        (PROGRAM, "sshd: [accepted]", 1),
        (PROGRAM, PROGRAM, 0),
        // a name no installed program has, and a path outside the system folders
        (PROGRAM, "helper", 0),
        (PROGRAM, "/opt/vendor/agent", 0),
        // installed into a folder of its own: a launcher may pass on its own name
        (installed_tool, "/usr/bin/tool-launcher", 0),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(root, "/usr/sbin/sshd", "\x7fELF sshd");
        write(root, "/var/lib/dpkg/info/openssh-server.list", "/usr/sbin/sshd\n");
        write(root, program, "\x7fELF");
        process(root, 4656, program, called, &[902]);
        sockets(root, &[("0A0200C0:9C40", HOME, "02", 902)]);
        let report = scan_with(root, None);
        let linked = about(&report, "CORR-SAME-PROGRAM");
        assert_eq!(linked.len(), expected, "{called}: {:#?}", report.findings);
        let Some(linked) = linked.first() else { continue };
        assert_eq!(linked.severity, Severity::Critical);
        let name = called.split([' ', ':']).next().expect("name");
        assert!(
            linked
                .evidence
                .contains(&format!("linked: PID 4656 calls itself {name}, which is not the program it runs")),
            "{}",
            linked.evidence
        );
        assert!(linked.description.contains("calls itself a program of the system"), "{}", linked.description);
    }
}

/// As seen with a real sample: run from the download folder, it copied itself into a hidden file in
/// a home folder and another in /tmp, and kept running. No network was needed to notice it.
#[test]
fn a_program_that_copied_itself_to_hidden_places_is_linked() {
    let copies = ["/home/anna/.cache/.helper", "/tmp/.helper"];
    for (name, content, hidden_name, expected) in [
        ("the same file", "\x7fELF same", true, 1),
        ("another file", "\x7fELF other", true, 0),
        ("not hidden", "\x7fELF same", false, 0),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(root, PROGRAM, "\x7fELF same");
        process(root, 4656, PROGRAM, PROGRAM, &[]);
        for copy in copies {
            let path =
                if hidden_name { copy.to_string() } else { copy.replace(".helper", "helper").replace(".cache/", "") };
            write(root, &path, content);
            fs::set_permissions(
                root.join(path.trim_start_matches('/')),
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .expect("mode");
        }
        let opts = ScanOptions {
            modules: vec![ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::Persistence, ModuleId::FsPerms],
            ..ScanOptions::default()
        };
        let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
        let linked = about(&report, "CORR-SAME-PROGRAM");
        assert_eq!(linked.len(), expected, "{name}: {:#?}", report.findings);
        let Some(linked) = linked.first() else { continue };
        assert_eq!(linked.severity, Severity::Critical);
        for copy in copies {
            assert!(linked.evidence.contains(copy), "{copy}: {}", linked.evidence);
        }
        assert!(linked.description.contains("copied itself to a hidden place"), "{}", linked.description);
        // what the file checks reported about the copies is listed under it
        for rule in ["FS-HOME-HIDDEN-PROGRAM", "FS-TMP-EXEC"] {
            assert!(
                about(&report, rule).iter().all(|f| f.part_of.as_deref() == Some(linked.title.as_str())),
                "{rule}: {:#?}",
                report.findings
            );
        }
    }
}

#[test]
fn a_program_that_removed_its_whole_folder_is_linked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // next to them: a folder with another name, one that differs in more than numbers, and a file
    // (not a folder) that differs only in numbers
    write(root, "/home/anna/.cache/thumbnails/x", "x");
    write(root, "/home/anna/apps/other-1.3/tool", "x");
    write(root, "/home/anna/apps/app-1.3", "a file");
    for old in [
        "/home/anna/.cache/.x/bot",
        "/home/anna/.cache/.x1/bot",
        "/home/anna/apps/app-1.2/tool",
        "/home/anna/gone/1/bot",
    ] {
        process(root, 4656, &format!("{old} (deleted)"), "bot", &[901, 902]);
        sockets(root, &[("0A0200C0:9C40", HOME, "01", 902)]);
        let report = scan_with(root, None);
        let linked = about(&report, "CORR-SAME-PROGRAM");
        assert!(linked.len() == 1 && linked[0].severity == Severity::Critical, "{old}: {:#?}", report.findings);
        fs::remove_dir_all(root.join("proc/4656")).expect("remove");
    }
}

#[test]
fn another_name_is_only_said_of_programs_from_home_or_temporary_folders() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    write(root, "/home/anna/.local/share/tool/versions/2.1.10", "\x7fELF");
    write(root, "/home/anna/apps/editor-linux-x64", "\x7fELF");
    process(root, 20, "/home/anna/.local/share/tool/versions/2.1.10", "tool", &[]);
    process(root, 21, "/home/anna/apps/editor-linux-x64", "editor", &[]);
    process(root, 22, "/home/anna/apps/editor-linux-x64", "/home/anna/apps/editor-linux-x64 --new-window", &[]);
    let report = scan_with(root, None);
    assert!(report.findings.iter().all(|f| !f.evidence.contains("calls itself")), "{:#?}", report.findings);
}
