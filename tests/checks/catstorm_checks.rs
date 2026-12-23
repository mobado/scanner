//! The first scan of a machine that is already infected, as after a test run of Catstorm, made up
//! in a temporary folder: a program of no package among systemd's own, started by two cron files, a
//! login script and an enabled unit, two of its processes on the network, and the program that
//! dropped it in a download folder. There is no clean baseline to compare with, and the report must
//! not bury the reader in findings about the same program.

use scanner::autobaseline::{auto_save_to, AutoBaseline};
use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::{Report, VerdictLevel};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const MODULES: [ModuleId; 5] =
    [ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::FsPerms, ModuleId::Persistence, ModuleId::DesktopSession];
const PROGRAM: &str = "/usr/lib/systemd/systemd-update-helper2";
const DROPPER: &str = "/home/anna/Downloads/free-cats";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
}

fn executable(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    write(root, abs, content);
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    symlink(target, p).expect("link");
}

fn program(fill: u8) -> Vec<u8> {
    let mut bytes = b"\x7fELF".to_vec();
    bytes.resize(20_000, fill);
    bytes
}

fn process(root: &Path, pid: u32, uid: u32, exe: &str, started: u64, sockets: &[u64]) {
    let base = format!("/proc/{pid}");
    let name = exe.rsplit('/').next().expect("name");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {started} 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    for (n, inode) in sockets.iter().enumerate() {
        symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{}", n + 3))).expect("socket");
    }
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    let files = "/usr/bin/true\n/usr/sbin/cron\n/usr/lib/systemd/systemd\n/usr/lib/systemd/system/cron.service\n/etc/profile.d/bash_completion.sh\n";
    write(root, "/var/lib/dpkg/info/base.list", files);
    executable(root, "/usr/bin/true", program(9));
    executable(root, "/usr/sbin/cron", program(8));
    executable(root, "/usr/lib/systemd/systemd", program(7));
    write(root, "/usr/lib/systemd/system/cron.service", "[Service]\nExecStart=/usr/sbin/cron -f\n");
    // ordinary things that start automatically: packaged programs, a user's own script, an alias,
    // and an AppImage at login
    write(root, "/etc/profile.d/bash_completion.sh", "if [ -x /usr/bin/true ]; then /usr/bin/true; fi\n");
    executable(root, "/home/anna/backup.sh", "#!/bin/sh\ntrue\n");
    write(root, "/var/spool/cron/crontabs/anna", "0 3 * * * /home/anna/backup.sh\n");
    executable(root, "/home/anna/Apps/Notes.AppImage", program(6));
    write(
        root,
        "/home/anna/.config/autostart/notes.desktop",
        "[Desktop Entry]\nType=Application\nExec=/home/anna/Apps/Notes.AppImage\n",
    );
    write(root, "/home/anna/.bashrc", "alias t=/home/anna/Apps/tool\n");
    executable(root, "/home/anna/Apps/tool", program(5));
    // a menu entry that opens one kind of link: it starts only when a user clicks such a link
    write(
        root,
        "/home/anna/.local/share/applications/tool-link.desktop",
        "[Desktop Entry]\nType=Application\nExec=/home/anna/Apps/tool %u\nMimeType=x-scheme-handler/tool\n",
    );
    write(
        root,
        "/home/anna/.config/mimeapps.list",
        "[Default Applications]\nx-scheme-handler/tool=tool-link.desktop\n",
    );
    process(root, 1, 0, "/usr/lib/systemd/systemd", 1, &[]);
}

fn infect(root: &Path) {
    executable(root, PROGRAM, program(1));
    executable(root, DROPPER, program(1));
    write(root, "/etc/cron.d/system-update", format!("*/10 * * * * root {PROGRAM}\n"));
    write(root, "/etc/cron.d/system-boot", format!("@reboot root {PROGRAM}\n"));
    write(root, "/etc/profile.d/system-update.sh", format!("{PROGRAM} >/dev/null 2>&1 &\n"));
    write(root, "/etc/systemd/system/system-update.service", format!("[Unit]\nDescription=System Update\n[Service]\nExecStart={PROGRAM}\n[Install]\nWantedBy=multi-user.target\n"));
    link(
        root,
        "/etc/systemd/system/multi-user.target.wants/system-update.service",
        "/etc/systemd/system/system-update.service",
    );
    process(root, 700, 0, PROGRAM, 500_000, &[901]);
    process(root, 701, 0, PROGRAM, 500_000, &[902]);
    process(root, 650, 1000, DROPPER, 500_000, &[]);
    let line = |n: u32, port: u16, inode: u32| {
        format!("   {n}: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0 100 0 0 10 0\n")
    };
    write(root, "/proc/net/tcp", format!("header\n{}{}", line(0, 8001, 901), line(1, 8002, 902)));
}

fn scan_with(root: &Path, baseline: Option<PathBuf>) -> Report {
    let opts = ScanOptions { modules: MODULES.to_vec(), baseline_compare: baseline, ..ScanOptions::default() };
    let mut report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    // the made-up system files belong to whoever runs the test, not to root
    report.findings.retain(|f| f.rule != "FS-SENSITIVE-PERMS");
    report.finalize();
    report
}

fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

fn about<'a>(report: &'a Report, rule: &str, text: &str) -> &'a Finding {
    let found: Vec<&Finding> =
        of(report, rule).into_iter().filter(|f| f.title.contains(text) || f.evidence.contains(text)).collect();
    assert_eq!(found.len(), 1, "{rule} about {text}: {:#?}", report.findings);
    found[0]
}

#[test]
fn ordinary_things_that_start_by_themselves_are_not_raised() {
    let dir = tempfile::tempdir().expect("tempdir");
    machine(dir.path());
    let report = scan_with(dir.path(), None);
    assert!(of(&report, "PERS-STARTS-UNOWNED").is_empty(), "{:#?}", of(&report, "PERS-STARTS-UNOWNED"));
    assert!(
        report.findings.iter().all(|f| !f.evidence.contains("starts a program that no package installed")),
        "{:#?}",
        report.findings
    );
    // the link handler is judged by its own rule, not raised for what it would start
    assert!(
        report.findings.iter().filter(|f| f.rule != "PERS-MIME-HANDLER").all(|f| f.severity < Severity::High),
        "{:#?}",
        report.findings
    );
}

#[test]
fn the_first_scan_of_an_infected_machine_finds_it_and_lists_it_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    infect(&root);
    let report = scan_with(&root, None);
    let hash = scanner::sys::sha256_bytes(&program(1));

    // every way it is started is High without any baseline
    for (rule, file) in [
        ("PERS-CRON-UNKNOWN", "/etc/cron.d/system-update"),
        ("PERS-CRON-REBOOT", "/etc/cron.d/system-boot"),
        ("PERS-SYSTEMD-LOCAL", "system-update.service"),
        ("PERS-STARTS-UNOWNED", "/etc/profile.d/system-update.sh"),
    ] {
        let found: Vec<&Finding> = of(&report, rule).into_iter().filter(|f| f.evidence.contains(file)).collect();
        assert!(!found.is_empty(), "{rule} about {file}: {:#?}", report.findings);
        for f in found {
            assert!(
                f.severity == Severity::High
                    && f.evidence.contains(&hash)
                    && f.evidence.contains("looks like part of the system"),
                "{f:#?}"
            );
        }
    }
    // one finding for the program's ports, whichever process holds them
    let listening = about(&report, "NET-LISTEN-UNKNOWN", PROGRAM);
    assert!(listening.severity == Severity::High && listening.title.contains("tcp/8001, tcp/8002"), "{listening:?}");
    assert!(listening.evidence.contains("PID 700") && listening.evidence.contains("PID 701"), "{}", listening.evidence);

    // linked without a baseline, with the rest listed under it
    let linked = about(&report, "CORR-SAME-PROGRAM", PROGRAM);
    assert!(
        linked.evidence.contains(&format!("linked: PID 650 runs {DROPPER}; started 0 s apart")),
        "{}",
        linked.evidence
    );
    assert_eq!(report.verdict().level, VerdictLevel::Alarm);
    let under = report.under(linked);
    for rule in [
        "PERS-CRON-REBOOT",
        "PERS-SYSTEMD-LOCAL",
        "PERS-STARTS-UNOWNED",
        "PERS-UNOWNED-LIB",
        "NET-LISTEN-UNKNOWN",
        "PROC-HOME-EXE",
    ] {
        assert!(
            under.iter().any(|f| f.rule == rule),
            "{rule} not under it: {:#?}",
            under.iter().map(|f| &f.rule).collect::<Vec<_>>()
        );
    }
    // a finding that is also about something else stays separate
    let own = about(&report, "PERS-CRON-USER", "backup.sh");
    assert!(own.part_of.is_none() && !report.is_listed_under_another(own));
    for f in report.findings.iter().filter(|f| !report.is_listed_under_another(f) && f.severity >= Severity::Medium) {
        assert!(!f.evidence.contains(PROGRAM) || f.rule == "CORR-SAME-PROGRAM", "listed by itself: {f:#?}");
    }

    // the text report names each finding once
    let text = report.to_text(false);
    assert!(text.contains(&format!("{}, listed here only", scanner::report::related(under.len()))), "{text}");
    assert!(text.contains("of them are listed under the critical finding"));
    for f in &under {
        assert_eq!(
            text.matches(&format!("{}  (", f.title)).count() + text.matches(&format!(". {}\n", f.title)).count(),
            of(&report, &f.rule).iter().filter(|o| o.title == f.title).count(),
            "{}",
            f.title
        );
    }
    assert!(!text.contains("[HIGH] 0 finding"));
    let html = report.to_html();
    assert!(html.contains(&format!("<details><summary>{}</summary>", scanner::report::related(under.len()))));
    // the JSON keeps every finding, and records where each belongs
    let json = report.to_json().expect("json");
    let read: Report = serde_json::from_str(&json).expect("read back");
    assert_eq!(read.findings.len(), report.findings.len());
    assert_eq!(read.under(about(&read, "CORR-SAME-PROGRAM", PROGRAM)).len(), under.len());
    // in a report without the Critical finding, the others stand on their own
    let mut without = report.clone();
    without.findings.retain(|f| f.rule != "CORR-SAME-PROGRAM");
    assert!(without.findings.iter().all(|f| !without.is_listed_under_another(f)));

    // such a machine does not get an automatic baseline
    let mut live = report.clone();
    live.scan_root = "/".into();
    live.running_as_root = true;
    // a bare made-up root has gaps of its own; these tests are about a scan that saw everything
    live.module_status.iter_mut().for_each(|s| s.outcome = "complete".into());
    assert!(matches!(auto_save_to(&live, &dir.path().join("baseline.json")), AutoBaseline::Skipped(_)));
}

#[test]
fn a_hidden_critical_finding_takes_nothing_with_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    machine(dir.path());
    infect(dir.path());
    let mut cfg = Config::default();
    cfg.ignore_rules.push("CORR-SAME-PROGRAM".into());
    let opts = ScanOptions { modules: MODULES.to_vec(), ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &cfg, &opts, &|_| {});
    assert!(report.findings.iter().all(|f| f.part_of.is_none()));
}

#[test]
fn a_new_version_of_the_scanner_says_how_to_check_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let install = |version: &str| {
        write(
            root,
            "/var/lib/dpkg/status",
            format!("Package: scanner\nStatus: install ok installed\nVersion: {version}\n\n"),
        );
        write(root, "/var/lib/dpkg/info/scanner.md5sums", format!("{version}  usr/bin/scanner\n"));
    };
    install("0.21.5-1");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let first = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let mut base = Baseline::from_report(&first);
    base.created_at = "1999-01-01 00:00:00 +0000".into();
    let path = root.join("baseline.json");
    base.save(&path).expect("save");
    install("0.23.0-1");
    let opts = ScanOptions { baseline_compare: Some(path), ..opts };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let changed = about(&report, "BASE-PACKAGE-CHANGED", "scanner");
    assert_eq!(changed.severity, Severity::Medium);
    assert!(changed.description.starts_with("One of these is scanner itself"), "{}", changed.description);
    assert!(
        changed.verify.iter().any(|c| c.contains("attestation verify")
            && c.contains("scanner_0.23.0-1_amd64.deb")
            && c.contains("--repo mobado/scanner")),
        "{:?}",
        changed.verify
    );
}
