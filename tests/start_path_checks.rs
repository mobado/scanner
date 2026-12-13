//! A program that something starts by a name without a path is found where that way of starting
//! looks for it, and linked to the process that runs the file. Made up in a temporary folder.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const MODULES: [ModuleId; 4] = [ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::FsPerms, ModuleId::Persistence];

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
}

fn program(root: &Path, abs: &str, fill: u8) {
    let mut bytes = b"\x7fELF".to_vec();
    bytes.resize(20_000, fill);
    write(root, abs, bytes);
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A process running `exe`, with a socket.
fn process(root: &Path, pid: u32, exe: &str, socket: u64) {
    let base = format!("/proc/{pid}");
    let name = exe.rsplit('/').next().expect("name");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 500000 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t0 0 0 0\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    symlink(format!("socket:[{socket}]"), root.join(format!("proc/{pid}/fd/3"))).expect("socket");
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/var/lib/dpkg/info/base.list", "/usr/bin/true\n/usr/lib/systemd/systemd\n");
    program(root, "/usr/bin/true", 9);
    program(root, "/usr/lib/systemd/systemd", 7);
    process(root, 1, "/usr/lib/systemd/systemd", 1);
    // the program that dropped the others started at the same time (a link between them)
    program(root, "/home/anna/Downloads/free-cats", 5);
    process(root, 650, "/home/anna/Downloads/free-cats", 900);
    write(root, "/proc/650/status", "Name:\tfree-cats\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: MODULES.to_vec(), ..ScanOptions::default() };
    let mut report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    report.findings.retain(|f| f.rule != "FS-SENSITIVE-PERMS");
    report.finalize();
    report
}

fn linked<'a>(report: &'a Report, file: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == "CORR-SAME-PROGRAM" && f.evidence.contains(file)).collect()
}

fn listening(root: &Path, ports: &[(u16, u64)]) {
    let line = |n: usize, port: u16, inode: u64| {
        format!("   {n}: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0 100 0 0 10 0\n")
    };
    let rows: String = ports.iter().enumerate().map(|(n, (port, inode))| line(n, *port, *inode)).collect();
    write(root, "/proc/net/tcp", format!("header\n{rows}"));
}

#[test]
fn a_name_without_a_path_is_found_where_cron_and_systemd_look_for_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // cron: a PATH= above the line (the file is in /usr/sbin, which cron's own list lacks)
    program(root, "/usr/sbin/evilcron", 1);
    write(root, "/etc/cron.d/evil", "PATH=/usr/local/bin:/usr/sbin:/usr/bin:/bin\n*/10 * * * * root evilcron\n");
    process(root, 700, "/usr/sbin/evilcron", 901);
    process(root, 701, "/usr/sbin/evilcron", 902);
    // systemd: ExecSearchPath= names the folder
    program(root, "/usr/lib/evilsearch/evilunit", 2);
    write(
        root,
        "/etc/systemd/system/search.service",
        "[Service]\nExecSearchPath=/usr/lib/evilsearch\nExecStart=evilunit\n[Install]\nWantedBy=multi-user.target\n",
    );
    process(root, 710, "/usr/lib/evilsearch/evilunit", 911);
    process(root, 711, "/usr/lib/evilsearch/evilunit", 912);
    // systemd without it: its fixed list has /usr/sbin
    program(root, "/usr/sbin/evildefault", 3);
    write(
        root,
        "/etc/systemd/system/default.service",
        "[Service]\nExecStart=evildefault\n[Install]\nWantedBy=multi-user.target\n",
    );
    process(root, 720, "/usr/sbin/evildefault", 921);
    process(root, 721, "/usr/sbin/evildefault", 922);
    // a name that no folder has
    write(
        root,
        "/etc/systemd/system/ghost.service",
        "[Service]\nExecStart=ghostly\n[Install]\nWantedBy=multi-user.target\n",
    );
    listening(root, &[(8001, 901), (8002, 902), (8011, 911), (8012, 912), (8021, 921), (8022, 922)]);
    let report = scan(root);
    for file in ["/usr/sbin/evilcron", "/usr/lib/evilsearch/evilunit", "/usr/sbin/evildefault"] {
        assert_eq!(
            linked(&report, file).len(),
            1,
            "{file}: {:#?}",
            report.findings.iter().map(|f| (&f.rule, &f.title)).collect::<Vec<_>>()
        );
    }
    // nothing is guessed for a name that cannot be found, and the report says it was not found
    assert!(report.findings.iter().all(|f| !f.evidence.contains("ghostly") || f.rule != "PERS-STARTS-UNOWNED"));
    assert!(report.notes.iter().any(|n| n.contains("ghostly") && n.contains("not found")), "{:?}", report.notes);
}

#[test]
fn cron_looks_in_its_own_list_when_the_file_sets_no_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // only in /usr/local/bin: not in cron's default /usr/bin:/bin, so cron would not find it either
    program(root, "/usr/local/bin/notcrons", 1);
    write(root, "/etc/cron.d/plain", "*/10 * * * * root notcrons\n");
    let report = scan(root);
    assert!(
        !report.findings.iter().any(|f| f.rule == "PERS-STARTS-UNOWNED" && f.evidence.contains("notcrons")),
        "{:#?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(report.notes.iter().any(|n| n.contains("notcrons")), "{:?}", report.notes);
    // a name in /usr/bin that no package ships is found, and judged
    program(root, "/usr/bin/crontool", 4);
    write(root, "/etc/cron.d/plain", "*/10 * * * * root crontool\n");
    let report = scan(root);
    // the finding about the cron file is raised, since it starts a program that no package installed
    assert!(
        report.findings.iter().any(|f| f.rule == "PERS-CRON-UNKNOWN"
            && f.severity == Severity::High
            && f.evidence.contains("/usr/bin/crontool")),
        "{:#?}",
        report.findings.iter().map(|f| (&f.rule, &f.title)).collect::<Vec<_>>()
    );
}
