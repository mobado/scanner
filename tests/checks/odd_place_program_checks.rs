//! Programs of no package that run from places where programs do not belong: a web folder, /etc,
//! /dev, /run, a hidden folder or file outside the home folders, or a place that the system
//! account running it can write to. A hacked web server often looks like `/var/www/html/a`, run by
//! www-data, connected to the internet on port 443. Made-up processes in a folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const RULE: &str = "PROC-ODD-PLACE";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn machine(root: &Path) {
    write(
        root,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nanna:x:1000:1000::/home/anna:/bin/bash\n",
    );
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n");
}

/// A process of `uid` running `exe` (an ELF file of no package), with one socket (inode 900+pid).
fn process(root: &Path, pid: u32, uid: u32, exe: &str) {
    write(root, exe, b"\x7fELF a program");
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (a) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\ta\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    symlink(format!("socket:[{}]", 900 + pid), root.join(format!("proc/{pid}/fd/3"))).expect("socket");
}

/// /proc/net/tcp: process `pid`'s socket connected to 106.14.90.51 port 443.
fn online(root: &Path, pids: &[(u32, u32)]) {
    let mut text = String::from("header\n");
    for (i, (pid, uid)) in pids.iter().enumerate() {
        text.push_str(&format!(
            "   {i}: 0F02000A:{:04X} 335A0E6A:01BB 01 00000000:00000000 00:00000000 00000000  {uid}        0 {} 2 0 0\n",
            40000 + i,
            900 + pid
        ));
    }
    write(root, "/proc/net/tcp", text);
}

/// The scan, with each module in a process of its own as a real scan runs them, and in this process:
/// both must say the same (proc_audit cannot see net_proc's connections; the linking step can).
fn scan(root: &Path) -> Report {
    let apart = ScanOptions {
        modules: vec![ModuleId::NetProc, ModuleId::ProcAudit],
        module_program: Some(std::path::PathBuf::from(env!("CARGO_BIN_EXE_scanner"))),
        ..ScanOptions::default()
    };
    let together = ScanOptions { module_program: None, ..apart.clone() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &apart, &|_| {});
    let here = run_scan(&SysRoot::new(root), &Config::default(), &together, &|_| {});
    let odd = |r: &Report| -> Vec<(Severity, String)> {
        r.findings.iter().filter(|f| f.rule == RULE).map(|f| (f.severity, f.evidence.clone())).collect()
    };
    assert_eq!(odd(&report), odd(&here), "in processes of their own and in one process");
    report
}

fn level(report: &Report, exe: &str) -> Option<Severity> {
    report.findings.iter().filter(|f| f.rule == RULE && f.evidence.contains(exe)).map(|f| f.severity).max()
}

/// (program, uid) of the action list's table.
const CASES: [(&str, u32); 7] = [
    ("/var/www/html/a", 33),
    ("/usr/share/.x", 33),
    ("/etc/.x/a", 0),
    ("/dev/x", 0),
    ("/run/x", 0),
    ("/var/lib/.a/a", 0),
    ("/srv/www/site/.cache/b", 33),
];

#[test]
fn a_program_of_no_package_in_an_odd_place_on_the_internet_is_high() {
    for (exe, uid) in CASES {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        machine(&root);
        process(&root, 700, uid, exe);
        online(&root, &[(700, uid)]);
        let report = scan(&root);
        let all: Vec<_> = report.findings.iter().map(|f| (f.severity, f.rule.clone())).collect();
        assert_eq!(level(&report, exe), Some(Severity::High), "{exe}: {all:?}");
    }
}

#[test]
fn the_same_programs_without_the_network_are_medium() {
    for (exe, uid) in CASES {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        machine(&root);
        process(&root, 700, uid, exe);
        assert_eq!(level(&scan(&root), exe), Some(Severity::Medium), "{exe}");
    }
}

#[test]
fn a_system_account_that_runs_a_program_from_where_it_can_write_is_high_on_the_internet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    // a folder anyone can write to, which www-data can too
    process(&root, 700, 33, "/var/cache/thing/agent");
    fs::set_permissions(root.join("var/cache/thing"), fs::Permissions::from_mode(0o777)).expect("chmod");
    online(&root, &[(700, 33)]);
    assert_eq!(level(&scan(&root), "/var/cache/thing/agent"), Some(Severity::High));
    // the same folder closed to it: not this rule
    fs::set_permissions(root.join("var/cache/thing"), fs::Permissions::from_mode(0o755)).expect("chmod");
    if !scanner::sys::is_root() {
        // (as root every folder is the scanner's own: the test would not say anything)
        let report = scan(&root);
        assert_eq!(level(&report, "/var/cache/thing/agent"), None);
    }
}

#[test]
fn ordinary_places_and_a_container_are_judged_as_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    process(&root, 700, 0, "/opt/app/bin/a");
    process(&root, 701, 0, "/usr/local/bin/b");
    process(&root, 702, 1000, "/home/anna/.local/bin/c");
    process(&root, 703, 0, "/opt/.hidden/d");
    // a process in a mount namespace of its own (a container): its paths are the container's
    process(&root, 704, 0, "/etc/.x/e");
    fs::create_dir_all(root.join("proc/704/ns")).expect("ns");
    symlink("mnt:[4026531841]", root.join("proc/704/ns/mnt")).expect("ns");
    fs::create_dir_all(root.join("proc/self/ns")).expect("ns");
    symlink("mnt:[4026531840]", root.join("proc/self/ns/mnt")).expect("ns");
    fs::create_dir_all(root.join("proc/1/ns")).expect("ns");
    symlink("mnt:[4026531840]", root.join("proc/1/ns/mnt")).expect("ns");
    online(&root, &[(700, 0), (701, 0), (702, 1000), (703, 0), (704, 0)]);
    let report = scan(&root);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == RULE).map(|f| f.evidence.clone()).collect();
    assert!(found.is_empty(), "{found:?}");
}

/// The host's own namespaces, as the scanner and process 1 see them.
fn host_namespaces(root: &Path) {
    for who in ["self", "1"] {
        fs::create_dir_all(root.join(format!("proc/{who}/ns"))).expect("ns");
        symlink("mnt:[4026531840]", root.join(format!("proc/{who}/ns/mnt"))).expect("ns");
        symlink("user:[4026531837]", root.join(format!("proc/{who}/ns/user"))).expect("ns");
    }
}

/// Process `pid` in a mount namespace of its own, in control group `cgroup`; made by root (the
/// host's user namespace) unless `user_made`.
fn in_namespace(root: &Path, pid: u32, cgroup: &str, user_made: bool) {
    fs::create_dir_all(root.join(format!("proc/{pid}/ns"))).expect("ns");
    symlink(format!("mnt:[{}]", 4026532000 + pid), root.join(format!("proc/{pid}/ns/mnt"))).expect("ns");
    let user = if user_made { format!("user:[{}]", 4026533000 + pid) } else { "user:[4026531837]".to_string() };
    symlink(user, root.join(format!("proc/{pid}/ns/user"))).expect("ns");
    write(root, &format!("/proc/{pid}/mountinfo"), "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
    write(root, &format!("/proc/{pid}/cgroup"), format!("0::{cgroup}\n"));
}

/// A process whose program file is not on the host at the path it shows (a deleted file, or a
/// container's own file): `/proc/<pid>/exe` leads nowhere here.
fn process_not_on_host(root: &Path, pid: u32, uid: u32, exe: &str) {
    process(root, pid, uid, exe);
    fs::remove_file(root.join(exe.trim_start_matches('/'))).expect("rm");
}

#[test]
fn a_hacked_web_server_with_its_own_private_tmp_is_judged_by_the_host_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    host_namespaces(&root);
    // Apache with PrivateTmp=yes: a mount namespace of its own, made by root for the service; the
    // file that runs is the host's /var/www/html/a
    process(&root, 700, 33, "/var/www/html/a");
    in_namespace(&root, 700, "/system.slice/apache2.service", false);
    online(&root, &[(700, 33)]);
    assert_eq!(level(&scan(&root), "/var/www/html/a"), Some(Severity::High));
    // without the network: Medium, as outside a namespace
    fs::remove_file(root.join("proc/net/tcp")).expect("rm");
    assert_eq!(level(&scan(&root), "/var/www/html/a"), Some(Severity::Medium));
}

#[test]
fn a_deleted_program_of_a_service_is_judged_by_the_path_it_ran_from() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    host_namespaces(&root);
    // the file is gone, so it cannot be compared: the service's namespace is root's, so it counts
    process_not_on_host(&root, 700, 33, "/var/www/html/a (deleted)");
    in_namespace(&root, 700, "/system.slice/apache2.service", false);
    online(&root, &[(700, 33)]);
    assert_eq!(level(&scan(&root), "/var/www/html/a"), Some(Severity::High));
}

#[test]
fn containers_flatpaks_snaps_and_packaged_servers_in_namespaces_stay_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    host_namespaces(&root);
    write(&root, "/var/lib/dpkg/info/nginx.list", "/usr/sbin/nginx\n");
    write(&root, "/var/lib/dpkg/info/php8.4-fpm.list", "/usr/sbin/php-fpm8.4\n");
    // a container's program: not on the host, and the group is the container engine's
    process_not_on_host(&root, 701, 0, "/etc/.x/a");
    in_namespace(&root, 701, "/system.slice/docker-0123456789abcdef.scope", false);
    // the same in a podman container, in a container of systemd-nspawn, and in Kubernetes
    process_not_on_host(&root, 702, 0, "/run/b");
    in_namespace(&root, 702, "/machine.slice/libpod-0123.scope/container", false);
    process_not_on_host(&root, 703, 0, "/dev/c");
    in_namespace(&root, 703, "/machine.slice/systemd-nspawn@box.service/payload", false);
    process_not_on_host(&root, 704, 0, "/var/www/d");
    in_namespace(&root, 704, "/kubepods.slice/kubepods-pod1.slice/cri-containerd-1.scope", false);
    // a Flatpak, made in a user namespace, even with the host's file
    process(&root, 705, 1000, "/var/www/html/e");
    in_namespace(&root, 705, "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-x.scope", true);
    // a snap's service
    process_not_on_host(&root, 706, 0, "/etc/.f/f");
    in_namespace(&root, 706, "/system.slice/snap.thing.daemon.service", false);
    // a person's own service, whose group they name themselves
    process_not_on_host(&root, 707, 1000, "/run/g");
    in_namespace(&root, 707, "/user.slice/user-1000.slice/user@1000.service/app.slice/docker-x.service", false);
    // packaged web servers in a service's namespace
    process(&root, 708, 33, "/usr/sbin/nginx");
    in_namespace(&root, 708, "/system.slice/nginx.service", false);
    process(&root, 709, 33, "/usr/sbin/php-fpm8.4");
    in_namespace(&root, 709, "/system.slice/php8.4-fpm.service", false);
    online(&root, &[(701, 0), (702, 0), (703, 0), (704, 0), (705, 1000), (706, 0), (707, 1000), (708, 33), (709, 33)]);
    let report = scan(&root);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == RULE).map(|f| f.evidence.clone()).collect();
    assert!(found.is_empty(), "{found:?}");
}
