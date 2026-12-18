//! File ownership. Anyone with root can add a line to a package's file list, so the list alone
//! proves nothing: code and settings also need the package's checksum. Also here: a program whose
//! file poses as another one, and the guest agents of virtual machines.

use md5::{Digest, Md5};
use scanner::autobaseline::{auto_save_to, AutoBaseline};
use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::modules::net_proc::Connection;
use scanner::modules::{correlate, proc_audit, Collector, ScanCtx};
use scanner::mounts::Mounts;
use scanner::pkgverify::{packages_of, report_false_listings};
use scanner::procinfo::{Account, ProcInfo};
use scanner::report::{Report, VerdictLevel};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const PROGRAM: &str = "/usr/sbin/uplugplay";
const UNIT: &str = "/usr/lib/systemd/system/uplugplay.service";
const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";
const LIST: &str = "/var/lib/dpkg/info/coreutils.list";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).expect("chmod");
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

fn md5(content: &[u8]) -> String {
    Md5::digest(content).iter().map(|b| format!("{b:02x}")).collect()
}

/// A package: its files, with the content dpkg recorded for each.
fn package(root: &Path, name: &str, files: &[(&str, &str)]) {
    let list: String = files.iter().map(|(path, _)| format!("{path}\n")).collect();
    write(root, &format!("/var/lib/dpkg/info/{name}.list"), list);
    let sums: String = files
        .iter()
        .map(|(path, content)| format!("{}  {}\n", md5(content.as_bytes()), path.trim_start_matches('/')))
        .collect();
    write(root, &format!("/var/lib/dpkg/info/{name}.md5sums"), sums);
    for (path, content) in files {
        executable(root, path, content);
    }
}

/// What a user with root does to make files look installed.
fn claim(root: &Path, paths: &[&str]) {
    let file = root.join(LIST.trim_start_matches('/'));
    let mut list = fs::read_to_string(&file).expect("list");
    paths.iter().for_each(|p| list.push_str(&format!("{p}\n")));
    fs::write(file, list).expect("write");
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    let status: String = ["coreutils", "cron"]
        .iter()
        .map(|n| format!("Package: {n}\nStatus: install ok installed\nVersion: 1\n\n"))
        .collect();
    write(root, "/var/lib/dpkg/status", status);
    package(root, "coreutils", &[("/usr/bin/ls", "the ls program")]);
    package(
        root,
        "cron",
        &[
            ("/usr/sbin/cron", "cron"),
            ("/usr/lib/systemd/system/cron.service", "[Service]\nExecStart=/usr/sbin/cron -f\n"),
        ],
    );
    link(root, &format!("{WANTS}/cron.service"), "/usr/lib/systemd/system/cron.service");
}

/// A program in /usr/sbin with a service among the packages' units, listening on a port.
fn plant(root: &Path) {
    executable(root, PROGRAM, program(1));
    write(root, UNIT, "[Service]\nExecStart=/usr/sbin/uplugplay\n");
    link(root, &format!("{WANTS}/uplugplay.service"), UNIT);
    let base = "/proc/700";
    write(
        root,
        &format!("{base}/stat"),
        "700 (uplugplay) S 1 700 700 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 1000000 0 0\n",
    );
    write(root, &format!("{base}/status"), "Name:\tuplugplay\nPPid:\t1\nUid:\t0 0 0 0\n");
    write(root, &format!("{base}/cmdline"), "/usr/sbin/uplugplay\0-Dcomsvc\0");
    link(root, &format!("{base}/exe"), PROGRAM);
    link(root, &format!("{base}/fd/3"), "socket:[901]");
    write(root, "/proc/net/tcp", "header\n   0: 00000000:0059 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 901 2 0 0\n");
}

fn scan_with(root: &Path, baseline: Option<PathBuf>) -> Report {
    let modules = vec![ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::Persistence];
    let opts = ScanOptions { modules, baseline_compare: baseline, ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

fn one<'a>(report: &'a Report, rule: &str, about: &str) -> &'a Finding {
    let found: Vec<&Finding> =
        of(report, rule).into_iter().filter(|f| f.title.contains(about) || f.evidence.contains(about)).collect();
    assert_eq!(found.len(), 1, "{rule} about {about}: {:#?}", report.findings);
    found[0]
}

#[test]
fn a_line_added_to_a_packages_list_does_not_make_a_planted_file_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    let clean = scan_with(root, None);
    assert!(of(&clean, "PERS-FALSE-LISTING").is_empty(), "{:#?}", clean.findings);
    plant(root);
    claim(root, &[PROGRAM, UNIT]);
    let report = scan_with(root, None);

    let listed = one(&report, "PERS-FALSE-LISTING", PROGRAM);
    assert_eq!(listed.severity, Severity::High);
    assert_eq!(listed.title, format!("Listed as part of coreutils, but coreutils has no checksum for it: {PROGRAM}"));
    assert!(listed.evidence.contains(&scanner::sys::sha256_bytes(&program(1))), "{}", listed.evidence);
    assert_eq!(one(&report, "PERS-FALSE-LISTING", UNIT).severity, Severity::High);
    // it counts as a program of no package everywhere
    assert_eq!(one(&report, "NET-LISTEN-UNKNOWN", "uplugplay").severity, Severity::High);
    let linked = one(&report, "CORR-SAME-PROGRAM", PROGRAM);
    assert_eq!(linked.severity, Severity::Critical);
    for part in [
        format!("starts by itself: {UNIT}: ExecStart=/usr/sbin/uplugplay"),
        format!("linked: {PROGRAM} is listed as part of coreutils, but nothing else bears that out"),
        format!("linked: {UNIT} is listed as part of coreutils, but nothing else bears that out"),
        "both lie among the packages' files".to_string(),
    ] {
        assert!(linked.evidence.contains(&part), "{part}\n{}", linked.evidence);
    }
    assert_eq!(listed.part_of.as_deref(), Some(linked.title.as_str()));
    assert!(report.inventory.persistence_files.contains_key(UNIT));
    assert_eq!(report.verdict().level, VerdictLevel::Alarm);
}

#[test]
fn what_a_package_ships_without_a_checksum_for_it_stays_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // a settings file, a data file a package writes itself, a package without checksums, a
    // folder, an alias and a link to a packaged program
    write(root, "/etc/coreutils.conf", "set by the user\n");
    write(root, "/var/lib/aspell/en.rws", "words");
    claim(
        root,
        &[
            "/etc/coreutils.conf",
            "/var/lib/aspell/en.rws",
            "/usr/bin",
            "/usr/bin/dir",
            "/usr/lib/systemd/system/crond.service",
        ],
    );
    link(root, "/usr/bin/dir", "ls");
    link(root, "/usr/lib/systemd/system/crond.service", "cron.service");
    let cron = "Package: cron\nStatus: install ok installed\nVersion: 1\n\n";
    let oddity = "Package: oddity\nStatus: install ok installed\nVersion: 1\n\n";
    write(root, "/var/lib/dpkg/status", format!("Package: coreutils\nStatus: install ok installed\nVersion: 1\nConffiles:\n /etc/coreutils.conf 0123456789abcdef0123456789abcdef\n\n{cron}{oddity}"));
    write(root, "/var/lib/dpkg/info/oddity.list", "/usr/bin/oddity\n");
    executable(root, "/usr/bin/oddity", "#!/bin/sh\n");
    let sys = SysRoot::new(root);
    let paths: Vec<String> =
        ["/etc/coreutils.conf", "/var/lib/aspell/en.rws", "/usr/bin/dir", "/usr/bin/oddity", "/usr/bin/ls"]
            .map(String::from)
            .to_vec();
    assert_eq!(packages_of(&sys, &paths).len(), paths.len(), "{:?}", packages_of(&sys, &paths));
    let report = scan_with(root, None);
    assert!(
        of(&report, "PERS-FALSE-LISTING").is_empty() && of(&report, "PERS-UNOWNED-BIN").is_empty(),
        "{:#?}",
        report.findings
    );
}

#[test]
fn changed_content_and_links_to_planted_programs_do_not_count_either() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    executable(root, "/usr/bin/ls", "another program");
    // a "settings file" outside /etc excuses nothing
    executable(root, "/usr/bin/hidden", program(3));
    claim(root, &["/usr/bin/hidden", "/usr/sbin/helper"]);
    write(root, "/var/lib/dpkg/status", "Package: coreutils\nStatus: install ok installed\nVersion: 1\nConffiles:\n /usr/bin/hidden 0123456789abcdef0123456789abcdef\n\n");
    executable(root, "/opt/x/helper", program(4));
    link(root, "/usr/sbin/helper", "/opt/x/helper");
    // a made-up package: a list and a matching checksum, but dpkg knows nothing of it
    let ghost = program(7);
    executable(root, "/usr/sbin/ghostd", &ghost);
    write(root, "/var/lib/dpkg/info/ghost.list", "/usr/sbin/ghostd\n");
    write(root, "/var/lib/dpkg/info/ghost.md5sums", format!("{}  usr/sbin/ghostd\n", md5(&ghost)));
    let sys = SysRoot::new(root);
    let paths: Vec<String> =
        ["/usr/bin/ls", "/usr/bin/hidden", "/usr/sbin/helper", "/usr/sbin/ghostd"].map(String::from).to_vec();
    assert!(packages_of(&sys, &paths).is_empty(), "{:?}", packages_of(&sys, &paths));
    let mut findings = Vec::new();
    report_false_listings(&sys, &mut findings);
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    // the changed program is reported by the checks of packaged files
    assert_eq!(
        titles,
        [
            "Listed as part of coreutils, but coreutils has no checksum for it: /usr/bin/hidden",
            "Listed as part of ghost, but no package ghost is installed: /usr/sbin/ghostd",
            "Listed as part of coreutils, but links to a program of no package: /usr/sbin/helper",
        ]
    );
}

#[test]
fn the_baseline_sees_a_list_that_apt_did_not_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    // the baseline's time is in whole seconds
    std::thread::sleep(Duration::from_millis(1100));
    let path = dir.path().join("baseline.json");
    let first = scan_with(&root, None);
    Baseline::from_report(&first).save(&path).expect("save");
    assert!(of(&scan_with(&root, Some(path.clone())), "BASE-PACKAGE-REPLACED").is_empty());
    std::thread::sleep(Duration::from_millis(1100));
    claim(&root, &["/var/lib/anything"]);
    let report = scan_with(&root, Some(path.clone()));
    let changed = one(&report, "BASE-PACKAGE-REPLACED", "coreutils");
    assert!(
        changed.severity == Severity::High && changed.evidence.contains("only the list of its files changed"),
        "{changed:?}"
    );

    // another package took over a file in an apt run: that rewrites the list too
    let at = |from_now: i64| {
        scanner::clock::local(
            scanner::clock::system_time(scanner::clock::now())
                .map(|t| if from_now < 0 { t - Duration::from_secs(60) } else { t + Duration::from_secs(60) })
                .and_then(|t| t.try_into().ok())
                .expect("time"),
            "%Y-%m-%d  %H:%M:%S",
        )
    };
    write(
        &root,
        "/var/log/apt/history.log",
        format!("Start-Date: {}\nCommandline: apt upgrade\nUpgrade: cron:amd64 (1, 2)\nEnd-Date: {}\n", at(-1), at(1)),
    );
    let report = scan_with(&root, Some(path));
    assert!(of(&report, "BASE-PACKAGE-REPLACED").is_empty(), "{:#?}", of(&report, "BASE-PACKAGE-REPLACED"));
    assert!(report.updated_packages.iter().any(|p| p == "coreutils"), "{:?}", report.updated_packages);
}

#[test]
fn an_older_baseline_gets_the_file_lists_from_a_clean_scan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let path = dir.path().join("baseline.json");
    let first = scan_with(&root, None);
    let mut old = Baseline::from_report(&first);
    for sum in old.package_sums.as_mut().expect("sums").values_mut() {
        assert_eq!(sum.split('+').count(), 3, "{sum}");
        let two = sum.rsplit_once('+').expect("part").0.to_string();
        *sum = two;
    }
    old.save(&path).expect("save");
    let mut report = scan_with(&root, Some(path.clone()));
    assert!(of(&report, "BASE-PACKAGE-REPLACED").is_empty());
    report.scan_root = "/".into();
    report.running_as_root = true;
    // a bare made-up root has gaps of its own; these tests are about a scan that saw everything
    report.module_status.iter_mut().for_each(|s| s.outcome = "complete".into());
    let AutoBaseline::Completed(_, parts) = auto_save_to(&report, &path) else { panic!("not completed") };
    assert!(parts.iter().any(|p| p.contains("file lists")), "{parts:?}");
    let new = Baseline::load(&path).expect("load");
    assert!(new.package_sums.expect("sums").values().all(|s| s.split('+').count() == 3));
}

/// A root process that shows `claimed` as its program while another file runs, in a namespace made
/// without root, as `read_proc` returns it.
fn pretending(pid: u32, claimed: &str) -> ProcInfo {
    let mounts = Mounts {
        namespace: format!("mnt:[{pid}]"),
        user_made: true,
        claimed: Some(claimed.into()),
        installed_here: true,
        ..Mounts::default()
    };
    ProcInfo {
        pid,
        ppid: 1,
        uid: 1000,
        state: 'S',
        exe: Some(format!("/proc/{pid}/root{claimed}")),
        mounts: Some(mounts),
        socket_fds: vec![(3, u64::from(pid))],
        ..ProcInfo::default()
    }
}

fn socket(inode: u32, local: &str, listening: bool) -> Connection {
    Connection {
        proto: "tcp".into(),
        local_addr: local.into(),
        local_port: 2222,
        remote_addr: "0.0.0.0".into(),
        remote_port: 0,
        state: "LISTEN".into(),
        listening,
        uid: 1000,
        inode: u64::from(inode),
        pid: Some(inode),
        process: None,
        cmdline: None,
        exe: None,
    }
}

#[test]
fn a_program_that_pretends_to_be_another_and_listens_is_critical() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    package(root, "openssh-server", &[("/usr/sbin/sshd", "the real sshd")]);
    // in a made-up /proc, a process's file is read where its path leads
    executable(root, "/proc/700/root/usr/sbin/sshd", program(5));
    executable(root, "/proc/701/root/usr/sbin/sshd", program(6));
    let processes = [pretending(700, "/usr/sbin/sshd"), pretending(701, "/usr/sbin/sshd")];
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let accounts = vec![Account {
        name: "anna".into(),
        uid: 1000,
        gid: 1000,
        home: "/home/anna".into(),
        shell: "/bin/bash".into(),
    }];
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &processes,
        accounts,
    };
    let run = |connections: Vec<Connection>| {
        let mut col = Collector::default();
        proc_audit::run(&ctx, &mut col);
        col.inventory.connections = connections;
        correlate::link(&ctx, &mut col);
        correlate::fold(&mut col.findings, &col.linked);
        col.findings
    };
    // reachable from this computer only: described, but nothing more
    let quiet = run(vec![socket(700, "127.0.0.1", true)]);
    assert!(quiet.iter().all(|f| f.rule != "CORR-SAME-PROGRAM"), "{quiet:#?}");
    let found = run(vec![socket(700, "0.0.0.0", true)]);
    let linked: Vec<&Finding> = found.iter().filter(|f| f.rule == "CORR-SAME-PROGRAM").collect();
    assert_eq!(linked.len(), 1, "{found:#?}");
    assert_eq!(linked[0].severity, Severity::Critical);
    assert_eq!(
        linked[0].title,
        "Several signs point to the same program: a program that pretends to be /usr/sbin/sshd"
    );
    for part in [
        "PID 700 runs /proc/700/root/usr/sbin/sshd",
        "linked: PID 700's program file pretends to be /usr/sbin/sshd",
        "on the network: listens on tcp port 2222",
        &scanner::sys::sha256_bytes(&program(5)),
    ] {
        assert!(linked[0].evidence.contains(part), "{part}\n{}", linked[0].evidence);
    }
    // the subject stays the same although the process ids change
    assert!(linked[0].subjects.iter().all(|s| !s.contains("/proc/")), "{:?}", linked[0].subjects);
    let posing: Vec<&Finding> = found.iter().filter(|f| f.rule == "PROC-FAKE-PROGRAM").collect();
    assert!(
        !posing.is_empty() && posing.iter().any(|f| f.part_of.as_deref() == Some(linked[0].title.as_str())),
        "{posing:#?}"
    );
}

/// A process of the user's that holds the virtual keyboard.
fn agent(root: &Path, pid: u32, exe: &str) {
    let name = exe.rsplit('/').next().expect("name");
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t0 0 0 0\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    write(root, &format!("{base}/maps"), "7f0-7f1 r-xp 00000000 08:01 42 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    link(root, &format!("{base}/exe"), exe);
    link(root, &format!("{base}/fd/3"), "/dev/uinput");
}

#[test]
fn an_unchanged_guest_agent_of_a_virtual_machine_is_information() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/share/wayland-sessions/plasma.desktop", "");
    package(root, "spice-vdagent", &[("/usr/sbin/spice-vdagentd", "spice")]);
    package(root, "open-vm-tools", &[("/usr/bin/vmtoolsd", "vmware")]);
    package(root, "virtualbox-guest-utils", &[("/usr/sbin/VBoxService", "virtualbox")]);
    // another package's file at such a path, a changed one, and one installed by hand
    package(root, "something", &[("/usr/sbin/qemu-ga", "not qemu")]);
    executable(root, "/usr/sbin/VBoxService", "changed since");
    executable(root, "/opt/VBoxGuestAdditions/sbin/VBoxService", "from the image");
    agent(root, 10, "/usr/sbin/spice-vdagentd");
    agent(root, 11, "/usr/bin/vmtoolsd");
    agent(root, 12, "/usr/sbin/VBoxService");
    agent(root, 13, "/usr/sbin/qemu-ga");
    agent(root, 14, "/opt/VBoxGuestAdditions/sbin/VBoxService");
    let opts = ScanOptions { modules: vec![ModuleId::DesktopSession], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let found: Vec<(&str, Severity)> = of(&report, "DESK-INPUT-INJECT")
        .iter()
        .map(|f| (f.evidence.split(' ').nth(1).expect("pid"), f.severity))
        .collect();
    let level = |pid: &str| found.iter().find(|f| f.0 == pid).map(|f| f.1);
    assert_eq!([level("10"), level("11")], [Some(Severity::Info); 2], "{found:?}");
    assert_eq!([level("12"), level("13"), level("14")], [Some(Severity::Medium); 3], "{found:?}");
    let spice = one(&report, "DESK-INPUT-INJECT", "spice-vdagentd");
    assert!(
        spice.title.contains("A virtual machine's guest agent")
            && spice.evidence.contains("exactly what package spice-vdagent ships"),
        "{spice:?}"
    );
}
