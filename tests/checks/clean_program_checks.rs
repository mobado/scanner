//! Ordinary programs that users install in their home folder, as the offline lab's false-alarm test
//! (`as-scanlab.sh clean`) runs them: a development server reachable from this computer only, an
//! application that updated itself while running, and Firefox as Mozilla's archive unpacks. None of
//! them may be High or Critical. Made up in a temporary folder, with documentation addresses.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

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

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn process(root: &Path, pid: u32, exe: &str, fds: &[&str]) {
    let base = format!("/proc/{pid}");
    let uid = uid();
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (x) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\tx\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{}\0", exe.trim_end_matches(" (deleted)")));
    link(root, &format!("{base}/exe"), exe);
    for (n, target) in fds.iter().enumerate() {
        link(root, &format!("{base}/fd/{}", n + 3), target);
    }
}

/// /proc/net/tcp with one listening socket on this address (as /proc writes it).
fn listening(root: &Path, address: &str, inode: u64) {
    write(root, "/proc/net/tcp", format!("header\n   0: {address} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {}        0 {inode} 2 0 0\n", uid()));
}

fn machine(root: &Path) {
    write(
        root,
        "/etc/passwd",
        format!("root:x:0:0:root:/root:/bin/bash\nanna:x:{}:{}::/home/anna:/bin/bash\n", uid(), uid()),
    );
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
    write(root, "/proc/net/tcp", "header\n");
}

fn scan(root: &Path, modules: &[ModuleId], baseline: Option<PathBuf>) -> Report {
    let opts = ScanOptions { modules: modules.to_vec(), baseline_compare: baseline, ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn about<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

fn worst(report: &Report) -> Option<&Finding> {
    report.findings.iter().filter(|f| f.severity >= Severity::High).max_by_key(|f| f.severity)
}

#[test]
fn a_new_port_only_this_computer_reaches_is_medium_and_one_the_network_reaches_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let baseline = dir.path().join("baseline.json");
    Baseline::from_report(&scan(&root, &[ModuleId::NetProc], None)).save(&baseline).expect("save");
    let server = "/home/anna/miniforge3/bin/python3.13";
    write(&root, server, "\x7fELF");
    process(&root, 700, server, &["socket:[901]"]);
    // 127.0.0.1:8000, then 0.0.0.0:8000
    for (address, expected) in [("0100007F:1F40", Severity::Medium), ("00000000:1F40", Severity::High)] {
        listening(&root, address, 901);
        let report = scan(&root, &[ModuleId::NetProc], Some(baseline.clone()));
        let new = about(&report, "BASE-LISTEN-NEW");
        assert_eq!(new.len(), 1, "{address}: {:#?}", report.findings);
        assert_eq!(new[0].severity, expected, "{address}");
    }
}

#[test]
fn an_application_that_updated_itself_while_it_ran_is_no_alarm() {
    let old = "/home/anna/.local/share/updater/app-1.2/app";
    for (newer, expected_deleted, expected_socket) in
        [(true, Severity::Low, Severity::Medium), (false, Severity::High, Severity::Critical)]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        if newer {
            write(root, "/home/anna/.local/share/updater/app-1.3/app", "\x7fELF");
        } else {
            fs::create_dir_all(root.join("home/anna/.local/share/updater")).expect("mkdir");
        }
        process(root, 700, &format!("{old} (deleted)"), &["socket:[901]"]);
        listening(root, "0100007F:1FBB", 901);
        let report = scan(root, &[ModuleId::NetProc, ModuleId::ProcAudit], None);
        assert_eq!(about(&report, "PROC-DELETED")[0].severity, expected_deleted, "{:#?}", report.findings);
        assert_eq!(about(&report, "NET-DELETED-SOCKET")[0].severity, expected_socket, "{:#?}", report.findings);
        if newer {
            assert!(worst(&report).is_none(), "{:#?}", worst(&report));
            assert!(about(&report, "NET-DELETED-SOCKET")[0].description.contains("updated itself"));
        }
    }
}

#[test]
fn firefox_as_mozilla_hands_it_out_is_no_alarm_but_a_lone_program_called_firefox_is() {
    let folder = "/home/anna/.local/share/apps/firefox";
    let cookies = "/home/anna/.mozilla/firefox/x.default-release/cookies.sqlite";
    for (whole, expected) in [(true, Severity::Medium), (false, Severity::High)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(root, cookies, "");
        write(root, &format!("{folder}/firefox"), "\x7fELF");
        if whole {
            write(root, &format!("{folder}/libxul.so"), "\x7fELF");
            write(root, &format!("{folder}/application.ini"), "[App]\nVendor=Mozilla\n");
        }
        process(root, 700, &format!("{folder}/firefox"), &[cookies]);
        write(root, "/proc/700/maps", format!("7f0000000000-7f0000001000 r-xp 00000000 00:00 0 {folder}/firefox\n"));
        let report = scan(root, &[ModuleId::ProcAudit], None);
        let open = about(&report, "PROC-SECRET-ACCESS");
        assert_eq!(open.len(), 1, "{:#?}", report.findings);
        assert_eq!(open[0].severity, expected, "{}", open[0].evidence);
        assert_eq!(open[0].evidence.contains("installed by hand"), whole);
    }
}

#[test]
fn an_appimage_with_its_own_loader_is_not_a_disguised_process() {
    let mount = "/tmp/.mount_kdenliAbC";
    for (argv0, disguised) in [
        (format!("{mount}/usr/bin/kdenlive"), false),
        ("/home/anna/Applications/kdenlive-26.08.3-x86_64.AppImage".to_string(), false),
        ("/usr/sbin/sshd".to_string(), true),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        write(
            root,
            "/proc/mounts",
            format!("kdenlive.AppImage {mount} fuse.kdenlive.AppImage ro,nosuid,nodev,relatime 0 0\n"),
        );
        let loader = format!("{mount}/lib64/ld-linux-x86-64.so.2");
        write(root, &loader, "\x7fELF");
        process(root, 700, &loader, &["socket:[901]"]);
        write(root, "/proc/700/cmdline", format!("{argv0}\0"));
        listening(root, "0100007F:1F40", 901);
        let report = scan(root, &[ModuleId::NetProc, ModuleId::ProcAudit], None);
        assert_eq!(!about(&report, "NET-ARGV0-MASK").is_empty(), disguised, "{argv0}: {:#?}", report.findings);
        if !disguised {
            assert!(worst(&report).is_none(), "{argv0}: {:#?}", worst(&report));
        }
    }
}
