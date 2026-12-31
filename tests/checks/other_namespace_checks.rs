//! Sockets of other network namespaces: `/proc/net/tcp` shows only the scanner's own, so the tables
//! of each other namespace are read through one of its processes. A reverse or bind shell there is
//! reported; a container's or a service's own servers and clients are not. A shell whose fd 0, 1
//! and 2 are sockets that are in no table that was read is reported too.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const HEADER: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
const UNIX_HEADER: &str = "Num       RefCount Protocol Flags    Type St Inode Path\n";
const HOST: &str = "net:[4026531840]";

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// A /proc/net/tcp line from `local` to `remote` (as /proc writes them) in `state`.
fn tcp(local: &str, remote: &str, state: &str, inode: u64) -> String {
    format!("   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000     0        0 {inode} 2 0 0\n")
}

/// A line of /proc/net/unix.
fn unix(inode: u64) -> String {
    format!("0000000000000000: 00000003 00000000 00000000 0001 03 {inode}\n")
}

/// A process `pid` running `exe` as `uid` in the network namespace `net`, with `fds` (fd, inode).
fn process(root: &Path, pid: u32, exe: &str, uid: u32, net: &str, fds: &[(u32, u64)]) {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(
        root,
        &format!("/proc/{pid}/status"),
        &format!("Name:\t{name}\nTgid:\t{pid}\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    );
    write(root, &format!("/proc/{pid}/cmdline"), &format!("{exe}\0"));
    if !root.join(exe.trim_start_matches('/')).exists() {
        write(root, exe, "\x7fELF");
    }
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    fs::create_dir_all(root.join(format!("proc/{pid}/ns"))).expect("ns");
    symlink(net, root.join(format!("proc/{pid}/ns/net"))).expect("net");
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    for (fd, inode) in fds {
        symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{fd}"))).expect("socket");
    }
}

/// This computer: PID 1 in the host's namespace, one ordinary connection, and the local sockets.
fn host(root: &Path, local: &[u64]) {
    process(root, 1, "/usr/lib/systemd/systemd", 0, HOST, &[]);
    write(root, "/proc/net/tcp", &format!("{HEADER}{}", tcp("0F02000A:9C40", "0A01A8C0:01BB", "01", 7000)));
    write(root, "/proc/net/unix", &format!("{UNIX_HEADER}{}", local.iter().map(|i| unix(*i)).collect::<String>()));
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn shells(report: &Report) -> Vec<(String, Severity, String)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "NET-REVSHELL" || f.rule == "NET-BINDSHELL")
        .map(|f| (f.rule.clone(), f.severity, f.evidence.clone()))
        .collect()
}

/// Findings of net_proc that name a process (the general notes of the module are left out).
fn about_processes(report: &Report) -> Vec<String> {
    report.findings.iter().filter(|f| f.pid.is_some()).map(|f| format!("{} {}", f.rule, f.title)).collect()
}

#[test]
fn a_reverse_shell_in_a_network_namespace_of_its_own_is_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root, &[]);
    let pid = 4242;
    process(root, pid, "/usr/bin/bash", 1000, "net:[4026532777]", &[(0, 9001), (1, 9001), (2, 9001)]);
    // 10.0.2.15:40000 -> 185.237.182.250:4444, in the shell's own table only
    write(
        root,
        &format!("/proc/{pid}/net/tcp"),
        &format!("{HEADER}{}", tcp("0F02000A:9C40", "FAB6EDB9:115C", "01", 9001)),
    );
    let got = shells(&scan(root));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].0.as_str(), got[0].1), ("NET-REVSHELL", Severity::Critical));
    assert!(got[0].2.contains("185.237.182.250:4444"), "{}", got[0].2);
    assert!(got[0].2.contains("net:[4026532777]"), "{}", got[0].2);
}

#[test]
fn a_bind_shell_in_another_namespace_is_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root, &[]);
    let pid = 4243;
    process(root, pid, "/usr/bin/nc", 0, "net:[4026532778]", &[(3, 9002)]);
    write(
        root,
        &format!("/proc/{pid}/net/tcp"),
        &format!("{HEADER}{}", tcp("00000000:7A69", "00000000:0000", "0A", 9002)),
    );
    let got = shells(&scan(root));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].0.as_str(), got[0].1), ("NET-BINDSHELL", Severity::Critical));
}

#[test]
fn a_shell_on_sockets_that_no_table_shows_is_high_and_one_on_local_sockets_is_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // 9104 is a local socket, as sshd gives a command without a terminal
    host(root, &[9104]);
    // a namespace whose tables cannot be read
    process(root, 4244, "/usr/bin/sh", 0, "net:[4026532779]", &[(0, 9003), (1, 9003), (2, 9003)]);
    process(root, 4245, "/usr/bin/bash", 1000, HOST, &[(0, 9104), (1, 9104), (2, 9104)]);
    // only one of its standard streams on a socket: a shell that talks to a program, not to the network
    process(root, 4246, "/usr/bin/bash", 1000, HOST, &[(1, 9005)]);
    let got = shells(&scan(root));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].0.as_str(), got[0].1), ("NET-REVSHELL", Severity::High));
    assert!(got[0].2.starts_with("PID 4244 "), "{}", got[0].2);
    assert!(got[0].2.contains("could not be read"), "{}", got[0].2);
}

#[test]
fn without_the_table_of_local_sockets_no_shell_is_guessed_at() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root, &[]);
    fs::remove_file(root.join("proc/net/unix")).expect("rm");
    process(root, 4247, "/usr/bin/bash", 1000, HOST, &[(0, 9104), (1, 9104), (2, 9104)]);
    assert!(shells(&scan(root)).is_empty());
}

#[test]
fn services_containers_and_flatpak_with_a_network_of_their_own_stay_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root, &[]);
    // a PrivateNetwork=yes service: its own loopback only
    let service = 4301;
    process(root, service, "/usr/sbin/privd", 0, "net:[4026532801]", &[(3, 9301)]);
    write(
        root,
        &format!("/proc/{service}/net/tcp"),
        &format!("{HEADER}{}", tcp("0100007F:1F90", "00000000:0000", "0A", 9301)),
    );
    write(root, &format!("/proc/{service}/cgroup"), "0::/system.slice/privd.service\n");
    // a web server in a container, open to the container's network, with a visitor connected; and
    // the container's shell that started it, which holds no socket
    let web = 4302;
    process(root, web, "/usr/sbin/nginx", 0, "net:[4026532802]", &[(6, 9302), (7, 9303)]);
    write(
        root,
        &format!("/proc/{web}/net/tcp"),
        &format!(
            "{HEADER}{}{}",
            tcp("00000000:0050", "00000000:0000", "0A", 9302),
            tcp("020011AC:0050", "FAB6EDB9:D431", "01", 9303)
        ),
    );
    write(root, &format!("/proc/{web}/cgroup"), "0::/system.slice/docker-0123abcd.scope\n");
    process(root, 4303, "/usr/bin/sh", 0, "net:[4026532802]", &[]);
    // a Flatpak app with its own network: a python program that calls out, a local server
    let app = 4304;
    process(root, app, "/usr/bin/python3", 1000, "net:[4026532803]", &[(5, 9304), (6, 9305)]);
    write(
        root,
        &format!("/proc/{app}/net/tcp"),
        &format!(
            "{HEADER}{}{}",
            tcp("0F02000A:9C41", "FAB6EDB9:01BB", "01", 9304),
            tcp("00000000:1F40", "00000000:0000", "0A", 9305)
        ),
    );
    write(
        root,
        &format!("/proc/{app}/cgroup"),
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.example.App-1.scope\n",
    );
    let report = scan(root);
    let named: Vec<String> = about_processes(&report).into_iter().filter(|f| !f.starts_with("NET-ORPHAN")).collect();
    assert!(named.is_empty(), "{named:?}");
}
