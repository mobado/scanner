//! Fixes from the review of 0.40.37: one dpkg index per scan, the failed-login window, a budget
//! per temporary folder, default ports only for packaged programs, SUID shells under a wildcard
//! exception. Made-up files in a temporary directory; nothing on the real system is read.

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

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    symlink(target, p).expect("symlink");
}

fn mode(root: &Path, abs: &str, bits: u32) {
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(bits)).expect("chmod");
}

fn process(root: &Path, pid: u32, uid: u32, exe: &str, environ: &str) {
    let name = exe.rsplit('/').next().unwrap_or("p");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} ({name}) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(root, &format!("/proc/{pid}/status"), &format!("Name:\t{name}\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("/proc/{pid}/cmdline"), name);
    write(root, &format!("/proc/{pid}/environ"), environ);
    write(root, &format!("/proc/{pid}/maps"), "7f00-7f01 r-xp 0 08:01 1 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    link(root, &format!("/proc/{pid}/exe"), exe);
}

fn scan(root: &Path, modules: &[ModuleId]) -> scanner::report::Report {
    scan_with(root, &Config::default(), modules)
}

fn scan_with(root: &Path, cfg: &Config, modules: &[ModuleId]) -> scanner::report::Report {
    let sys = SysRoot::new(root);
    run_scan(&sys, cfg, &ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() }, &|_| {})
}

#[test]
fn thousands_of_equal_preload_entries_read_dpkg_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: libc6\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/libc6.list", "/usr/lib/x86_64-linux-gnu/libc.so.6\n");
    let many = vec!["/usr/lib/libhide.so"; 3000].join(":");
    process(root, 40, 0, "/usr/bin/sleep", &format!("LD_PRELOAD={many}\0"));
    let sys = SysRoot::new(root);
    let (took, report) = crate::cpu::cpu_of(|| {
        run_scan(
            &sys,
            &Config::default(),
            &ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() },
            &|_| {},
        )
    });
    assert!(took.as_secs() < 20, "{took:?}");
    assert!(sys.dpkg_index_builds() <= 1, "built {} times", sys.dpkg_index_builds());
    let finding = report.findings.iter().find(|f| f.rule == "PROC-LD-PRELOAD").expect("preload finding");
    assert_eq!(finding.evidence.matches("libhide.so").count(), 1, "entries are judged and shown once");
}

#[test]
fn a_new_scan_reads_dpkg_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: a\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/a.list", "/usr/bin/a\n");
    write(root, "/usr/bin/a", "x");
    mode(root, "/usr/bin/a", 0o755);
    let sys = SysRoot::new(root);
    scanner::pkgverify::owned_paths(&sys, &["/usr/bin/a".to_string()]);
    let before = sys.dpkg_index_builds();
    scanner::pkgverify::owned_paths(&sys, &["/usr/bin/a".to_string()]);
    assert_eq!(sys.dpkg_index_builds(), before, "the index is kept within a scan");
    sys.reset_dpkg_index();
    scanner::pkgverify::owned_paths(&sys, &["/usr/bin/a".to_string()]);
    assert_eq!(sys.dpkg_index_builds(), before + 1);
}

fn auth_report(log: &str) -> scanner::report::Report {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/var/log/auth.log", log);
    scan(dir.path(), &[ModuleId::AuthLogs])
}

#[test]
fn typing_mistakes_over_weeks_are_not_a_guessing_run() {
    let mut log = String::new();
    // one wrong password on each of five days, every one followed by a good login
    for day in [3, 8, 13, 18, 23] {
        log.push_str(&format!(
            "2026-11-{day:02}T09:00:00+0100 h sshd[1]: Failed password for anna from 192.168.1.20 port 1 ssh2\n"
        ));
        log.push_str(&format!(
            "2026-11-{day:02}T09:00:30+0100 h sshd[1]: Accepted publickey for anna from 192.168.1.20 port 1 ssh2\n"
        ));
    }
    let report = auth_report(&log);
    assert!(!report.has_rule("AUTH-SSH-SUCCESS-AFTER-FAIL"), "{:?}", report.findings);
}

#[test]
fn a_guessing_run_followed_by_a_login_is_critical_every_time() {
    let mut log = String::new();
    for day in 20..22 {
        for i in 0..20 {
            log.push_str(&format!(
                "2026-11-{day}T10:{:02}:{:02}+0100 h sshd[1]: Failed password for anna from 203.0.113.5 port 1 ssh2\n",
                i / 2,
                (i % 2) * 30
            ));
        }
        log.push_str(&format!(
            "2026-11-{day}T10:12:00+0100 h sshd[1]: Accepted password for anna from 203.0.113.5 port 1 ssh2\n"
        ));
    }
    let report = auth_report(&log);
    let hits = report.findings.iter().filter(|f| f.rule == "AUTH-SSH-SUCCESS-AFTER-FAIL").count();
    assert_eq!(hits, 2, "{:?}", report.findings);
    assert!(report.findings.iter().any(|f| f.severity == Severity::Critical));
}

#[test]
fn a_full_tmp_does_not_hide_a_program_in_dev_shm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let tmp = root.join("tmp/many");
    fs::create_dir_all(&tmp).expect("mkdir");
    for i in 0..50_001 {
        fs::write(tmp.join(format!("f{i}")), "").expect("file");
    }
    write(root, "/dev/shm/dropper", "\u{7f}ELF\u{2}\u{1}\u{1}");
    mode(root, "/dev/shm/dropper", 0o755);
    let report = scan(root, &[ModuleId::FsPerms, ModuleId::ProcAudit, ModuleId::Persistence]);
    let titles: Vec<&str> = report.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(report.findings.iter().any(|f| f.evidence.contains("/dev/shm/dropper")), "{titles:?}");
    let big = report.findings.iter().find(|f| f.rule == "SCAN-DIR-TOO-BIG" && f.title.contains("/tmp"));
    assert_eq!(big.expect("the /tmp budget ran out").severity, Severity::Medium);
}

fn listener(root: &Path, pid: u32, exe: &str, port: u16, inode: u32) {
    let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    write(
        root,
        "/proc/net/tcp",
        &format!("{hdr}   0: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0\n"),
    );
    process(root, pid, 1000, exe, "");
    link(root, &format!("/proc/{pid}/fd/5"), &format!("socket:[{inode}]"));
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

#[test]
fn a_home_program_on_the_kde_connect_port_is_still_unknown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "kdeconnect", "/usr/bin/kdeconnectd", "kdeconnect");
    write(root, "/home/u/x", "not a package");
    mode(root, "/home/u/x", 0o755);
    listener(root, 60, "/home/u/x", 1720, 9001);
    let report = scan(root, &[ModuleId::NetProc]);
    assert!(report.has_rule("NET-LISTEN-UNKNOWN"), "{:?}", report.findings);
}

#[test]
fn a_packaged_program_on_the_kde_connect_port_is_expected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "kdeconnect", "/usr/bin/kdeconnectd", "kdeconnect");
    write(root, "/usr/bin/kdeconnectd", "kdeconnect");
    mode(root, "/usr/bin/kdeconnectd", 0o755);
    listener(root, 61, "/usr/bin/kdeconnectd", 1720, 9002);
    let report = scan(root, &[ModuleId::NetProc]);
    assert!(!report.has_rule("NET-LISTEN-UNKNOWN"), "{:?}", report.findings);
}

#[test]
fn a_port_the_person_added_holds_for_every_program() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    dpkg_with(root, "kdeconnect", "/usr/bin/kdeconnectd", "kdeconnect");
    write(root, "/home/u/x", "not a package");
    mode(root, "/home/u/x", 0o755);
    listener(root, 62, "/home/u/x", 40123, 9003);
    let mut cfg = Config::default();
    cfg.allowed_listen_ports.push("tcp/40123".into());
    let report = scan_with(root, &cfg, &[ModuleId::NetProc]);
    assert!(!report.has_rule("NET-LISTEN-UNKNOWN"), "{:?}", report.findings);
}

#[test]
fn a_shell_copied_to_a_whitelisted_wildcard_name_is_a_suid_shell() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let shell = "\u{7f}ELF pretend this is bash, long enough to be its own content";
    write(root, "/usr/bin/bash", shell);
    mode(root, "/usr/bin/bash", 0o755);
    write(root, "/opt/x/chrome-sandbox", shell);
    mode(root, "/opt/x/chrome-sandbox", 0o4755);
    let report = scan(root, &[ModuleId::FsPerms]);
    let finding =
        report.findings.iter().find(|f| f.rule == "FS-SUID-SHELL" && f.title.contains("/opt/x/chrome-sandbox"));
    assert_eq!(finding.expect("SUID shell").severity, Severity::Critical, "{:?}", report.findings);
}

#[test]
fn an_unpackaged_file_under_opt_matching_only_a_wildcard_is_at_least_medium() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/opt/y/chrome-sandbox", "\u{7f}ELF a helper of some app");
    mode(root, "/opt/y/chrome-sandbox", 0o4755);
    let report = scan(root, &[ModuleId::FsPerms]);
    let finding =
        report.findings.iter().find(|f| f.rule == "FS-SUID-UNKNOWN" && f.title.contains("/opt/y/chrome-sandbox"));
    assert!(finding.expect("a finding").severity >= Severity::Medium, "{:?}", report.findings);
}

/// Every finding is written in English: no å, ä or ö in what `Finding::new` is given as a title,
/// nor in the evidence text written before the first `.verify(`.
#[test]
fn no_finding_text_has_swedish_letters() {
    fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read_dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    assert!(all.len() > 20);
    let mut bad = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        for (at, _) in text.match_indices("Finding::new(") {
            let rest = &text[at..];
            let end = rest.find(".verify(").unwrap_or(rest.len().min(1500)).min(1500);
            let end = (0..=end).rev().find(|i| rest.is_char_boundary(*i)).unwrap_or(0);
            if rest[..end].chars().any(|c| "åäöÅÄÖ".contains(c)) {
                bad.push(format!("{}: {}", path.display(), rest.lines().next().unwrap_or("")));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn an_sgid_copy_of_a_shell_is_a_shell_too() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let shell = "\u{7f}ELF pretend this is bash, long enough to be its own content";
    write(root, "/usr/bin/bash", shell);
    mode(root, "/usr/bin/bash", 0o755);
    write(root, "/usr/local/bin/sysd", shell);
    mode(root, "/usr/local/bin/sysd", 0o2755);
    let report = scan(root, &[ModuleId::FsPerms]);
    let finding = report.findings.iter().find(|f| f.rule == "FS-SUID-SHELL" && f.title.contains("/usr/local/bin/sysd"));
    assert_eq!(finding.expect("SGID shell").severity, Severity::High, "{:?}", report.findings);
}

#[test]
fn a_root_suid_file_of_no_package_is_high() {
    use scanner::modules::fs_perms::unknown_suid_severity;
    use scanner::pkgverify::Verdict;
    let package = || "sudo".to_string();
    // SUID root: of no package or changed is High, a package's unchanged file Medium
    assert_eq!(unknown_suid_severity(true, Some(&Verdict::NotPackaged)), Severity::High);
    assert_eq!(unknown_suid_severity(true, Some(&Verdict::Differs { package: package() })), Severity::High);
    assert_eq!(
        unknown_suid_severity(true, Some(&Verdict::MatchesButNoUpgrade { package: package() })),
        Severity::Medium
    );
    assert_eq!(
        unknown_suid_severity(true, Some(&Verdict::Upgraded { package: package(), how: "apt".into() })),
        Severity::Medium
    );
    assert_eq!(unknown_suid_severity(true, Some(&Verdict::Unreadable { package: package() })), Severity::Medium);
    // without dpkg's records nothing is known: as before
    assert_eq!(unknown_suid_severity(true, None), Severity::Medium);
    // SGID alone stays Low
    assert_eq!(unknown_suid_severity(false, Some(&Verdict::NotPackaged)), Severity::Low);
}

#[test]
fn mnt_and_media_are_walked_on_the_root_file_system() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for file in ["/mnt/.x/sysd", "/media/anna/.y"] {
        write(root, file, "\u{7f}ELF a program of nobody");
        mode(root, file, 0o2755);
    }
    let found = |report: &scanner::report::Report, file: &str| {
        report.findings.iter().any(|f| f.rule.starts_with("FS-SUID") && f.title.contains(file))
    };
    let report = scan(root, &[ModuleId::FsPerms]);
    assert!(found(&report, "/mnt/.x/sysd") && found(&report, "/media/anna/.y"), "{:?}", report.findings);
    // a whitelist written before still names them: they are walked all the same
    let mut cfg = Config::default();
    assert!(!cfg.fs_exclude_paths.iter().any(|p| p == "/mnt" || p == "/media"));
    cfg.fs_exclude_paths.extend(["/mnt".to_string(), "/media".to_string()]);
    let report = scan_with(root, &cfg, &[ModuleId::FsPerms]);
    assert!(found(&report, "/mnt/.x/sysd") && found(&report, "/media/anna/.y"), "{:?}", report.findings);
    // a folder below them that the person excluded stays out
    cfg.fs_exclude_paths.push("/mnt/.x".to_string());
    let report = scan_with(root, &cfg, &[ModuleId::FsPerms]);
    assert!(!found(&report, "/mnt/.x/sysd") && found(&report, "/media/anna/.y"));
}

/// A network disk in /mnt that does not answer would hold the walk the moment its mount point is
/// opened or asked about, so the mount points under /mnt and /media are taken from the mount table
/// and left before anything is asked (0.40.68 opened them first). Here the mount points are folders
/// of the root's own file system, as a disk that is not yet mounted is: what the table names is
/// left all the same, the rest of /mnt is walked.
#[test]
fn mount_points_in_mnt_and_media_are_left_before_they_are_opened() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for file in ["/mnt/.x/sysd", "/mnt/nas/.z/sysd", "/media/anna/usb/.y/sysd", "/mnt/sp ace/.w/sysd"] {
        write(root, file, "\u{7f}ELF a program of nobody");
        mode(root, file, 0o2755);
    }
    write(
        root,
        "/proc/mounts",
        "/dev/sda1 / ext4 rw 0 0\nsrv:/x /mnt/nas nfs4 rw,hard 0 0\n/dev/sdb1 /media/anna/usb vfat rw 0 0\n\
         //srv/share /mnt/sp\\040ace cifs rw 0 0\n",
    );
    let found = |report: &scanner::report::Report, file: &str| {
        report.findings.iter().any(|f| f.rule.starts_with("FS-SUID") && f.title.contains(file))
    };
    let report = scan(root, &[ModuleId::FsPerms]);
    assert!(found(&report, "/mnt/.x/sysd"), "{:?}", report.findings);
    for left in ["/mnt/nas/.z/sysd", "/media/anna/usb/.y/sysd", "/mnt/sp ace/.w/sysd"] {
        assert!(!found(&report, left), "{left}: {:?}", report.findings);
    }
}
