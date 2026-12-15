//! What a run of Mirai looks like, made up in a temporary folder: root runs a program of no package
//! from a download folder; it talks to a command server on the internet and scans for new victims
//! through a raw socket, in several processes. Nothing starts it again: it lives until the
//! computer restarts.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::modules::netwatch::raw_sockets;
use scanner::report::{Report, VerdictLevel};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const MODULES: [ModuleId; 3] = [ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::Persistence];
const MIRAI: &str = "/home/anna/Downloads/mirai.x86";
/// 198.51.100.7, an internet address, as the kernel writes it.
const SERVER: &str = "076433C6";
/// 10.0.0.5, on the local network.
const NEIGHBOUR: &str = "0500000A";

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

fn process(root: &Path, pid: u32, uid: u32, exe: &str, cmdline: &str, sockets: &[u64]) {
    let base = format!("/proc/{pid}");
    let name = exe.trim_end_matches(" (deleted)").rsplit('/').next().expect("name");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t{uid} {uid} {uid} {uid}\n"));
    write(root, &format!("{base}/cmdline"), format!("{cmdline}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    for (n, inode) in sockets.iter().enumerate() {
        symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{}", n + 3))).expect("socket");
    }
}

/// An established TCP connection from this computer to `address` port `port`.
fn connection(n: usize, address: &str, port: u16, inode: u64) -> String {
    format!("   {n}: 1400000A:{:04X} {address}:{port:04X} 01 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0 100 0 0 10 0\n", 40_000 + n)
}

fn tcp(root: &Path, lines: &[String]) {
    write(root, "/proc/net/tcp", format!("header\n{}", lines.concat()));
}

/// Raw sockets, as (protocol, inode).
fn raw(root: &Path, sockets: &[(u16, u64)]) {
    let lines: String = sockets.iter().enumerate().map(|(n, (protocol, inode))| format!("   {n}: 00000000:{protocol:04X} 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 {inode} 2 0000000000000000 0\n")).collect();
    write(root, "/proc/net/raw", format!("  sl  local_address rem_address   st\n{lines}"));
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/var/lib/dpkg/info/base.list", "/usr/bin/ping\n/usr/bin/python3.13\n/usr/lib/systemd/systemd\n");
    program(root, "/usr/bin/ping", 9);
    program(root, "/usr/bin/python3.13", 8);
    process(root, 1, 0, "/usr/lib/systemd/systemd", "init", &[]);
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: MODULES.to_vec(), ..ScanOptions::default() };
    let mut report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    // the made-up system files belong to whoever runs the test, not to root
    report.findings.retain(|f| f.rule != "FS-SENSITIVE-PERMS");
    report.finalize();
    report
}

fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

fn one<'a>(report: &'a Report, rule: &str) -> &'a Finding {
    let found = of(report, rule);
    assert_eq!(found.len(), 1, "{rule}: {:#?}", report.findings);
    found[0]
}

#[test]
fn raw_sockets_are_read_with_their_protocol() {
    let text = "  sl  local_address rem_address   st\n   6: 00000000:0006 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 951 2 0 0\n 255: 00000000:00FF 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 952 2 0 0\nbroken\n";
    let found: Vec<(u16, u32, u64)> =
        raw_sockets(text, false).into_iter().map(|(protocol, _, uid, inode)| (protocol, uid, inode)).collect();
    assert_eq!(found, [(6, 0, 951), (255, 1000, 952)]);
}

#[test]
fn mirai_without_persistence_is_called_an_intrusion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    program(root, MIRAI, 1);
    // one process talks to its server, two more scan through the raw socket
    process(root, 700, 0, MIRAI, "/bin/busybox", &[901]);
    process(root, 701, 0, MIRAI, "/bin/busybox", &[950]);
    process(root, 702, 0, MIRAI, "/bin/busybox", &[950]);
    tcp(root, &[connection(0, SERVER, 1312, 901)]);
    raw(root, &[(6, 950)]);
    let report = scan(root);
    let hash = scanner::sys::sha256_bytes(&fs::read(root.join(MIRAI.trim_start_matches('/'))).expect("read"));

    let linked = one(&report, "CORR-SAME-PROGRAM");
    assert_eq!(linked.severity, Severity::Critical);
    for part in [
        "root runs it (PID 700) from a place users can write to, no package installed it, and it talks to the internet",
        "on the network: connects to 198.51.100.7 port 1312",
        "on the network: sends packets it builds itself through a raw socket (TCP)",
        &hash,
    ] {
        assert!(linked.evidence.contains(part), "{part}\n{}", linked.evidence);
    }
    assert!(linked.description.contains("until the next restart"), "{}", linked.description);
    assert!(!linked.evidence.contains("starts by itself"));
    let verdict = report.verdict();
    assert!(
        verdict.level == VerdictLevel::Alarm && verdict.headline.contains("probably compromised"),
        "{}",
        verdict.headline
    );

    let outbound = one(&report, "NET-OUTBOUND-UNUSUAL");
    assert!(outbound.severity == Severity::High && outbound.evidence.contains("1312"), "{outbound:?}");
    let sends = one(&report, "NET-RAW-SOCKET");
    assert!(
        sends.severity == Severity::High && sends.evidence.contains("raw socket(s) for TCP: 1, held by PID 701, 702"),
        "{sends:?}"
    );
    assert!(sends.verify.iter().any(|c| c.contains("ss -w -a -p")));
    // one finding for the program, however many processes it has
    let odd = one(&report, "PROC-ROOT-ODD-PATH");
    assert!(odd.evidence.contains("3 processes run it, also PID 701, 702") && odd.subjects.len() == 1, "{odd:?}");
    // all of it listed under the Critical finding
    let under: Vec<&str> = report.under(linked).iter().map(|f| f.rule.as_str()).collect();
    for rule in ["NET-OUTBOUND-UNUSUAL", "NET-RAW-SOCKET", "PROC-ROOT-ODD-PATH", "PROC-HOME-EXE"] {
        assert!(under.contains(&rule), "{rule} not under it: {under:?}");
    }
    assert!(report.inventory.connections.iter().any(|c| c.proto == "raw" && c.state == "TCP" && c.pid == Some(701)));
}

#[test]
fn a_raw_socket_alone_ties_a_program_in_a_temporary_folder_to_the_internet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // it deleted itself, as such programs do
    process(root, 800, 0, "/tmp/.x/bot (deleted)", "bot", &[950]);
    raw(root, &[(255, 950)]);
    let report = scan(root);
    let linked = one(&report, "CORR-SAME-PROGRAM");
    assert!(
        linked.evidence.contains("through a raw socket (any protocol)") && linked.evidence.contains("removed the file"),
        "{}",
        linked.evidence
    );
    let deleted = one(&report, "PROC-DELETED");
    assert_eq!(deleted.severity, Severity::Critical);
}

#[test]
fn each_sign_missing_leaves_it_short_of_an_intrusion() {
    let scan_with = |uid: u32, exe: &str, address: &str| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        machine(root);
        program(root, exe, 2);
        process(root, 700, uid, exe, "tool", &[901]);
        tcp(root, &[connection(0, address, 1312, 901)]);
        scan(root)
    };
    // all four: linked
    assert_eq!(of(&scan_with(0, MIRAI, SERVER), "CORR-SAME-PROGRAM").len(), 1);
    // not root: the user's own game or tool
    let own = scan_with(1000, MIRAI, SERVER);
    assert!(of(&own, "CORR-SAME-PROGRAM").is_empty(), "{:#?}", own.findings);
    assert_eq!(one(&own, "NET-OUTBOUND-UNUSUAL").severity, Severity::Medium);
    // not in a place users can write to: installed by hand; its connection is High
    let local = scan_with(0, "/usr/local/bin/agent", SERVER);
    assert!(of(&local, "CORR-SAME-PROGRAM").is_empty(), "{:#?}", local.findings);
    assert_eq!(one(&local, "NET-OUTBOUND-UNUSUAL").severity, Severity::High);
    // only the local network
    let near = scan_with(0, MIRAI, NEIGHBOUR);
    assert!(of(&near, "CORR-SAME-PROGRAM").is_empty(), "{:#?}", near.findings);
    // installed by a package
    let packaged = scan_with(0, "/usr/bin/ping", SERVER);
    assert!(of(&packaged, "CORR-SAME-PROGRAM").is_empty(), "{:#?}", packaged.findings);
    assert_eq!(one(&packaged, "NET-OUTBOUND-UNUSUAL").severity, Severity::Medium);
}

#[test]
fn installed_programs_may_hold_raw_sockets_and_an_unseen_owner_may_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // ping with ICMP, and a script that builds TCP packets
    process(root, 600, 0, "/usr/bin/ping", "ping", &[960]);
    process(root, 601, 0, "/usr/bin/python3.13", "python3", &[961]);
    raw(root, &[(1, 960), (6, 961)]);
    let report = scan(root);
    let script = one(&report, "NET-RAW-SOCKET");
    assert!(script.severity == Severity::Medium && script.title.ends_with("/usr/bin/python3.13"), "{script:?}");
    // nobody holds this one, and this scan could see every process
    raw(root, &[(6, 970)]);
    let report = scan(root);
    let unseen = one(&report, "NET-RAW-SOCKET");
    assert!(unseen.severity == Severity::High && unseen.title.starts_with("Something sends"), "{unseen:?}");
}

fn socket(
    proto: &str,
    local: &str,
    port: u16,
    remote: &str,
    remote_port: u16,
    listening: bool,
) -> scanner::modules::net_proc::Connection {
    scanner::modules::net_proc::Connection {
        proto: proto.into(),
        local_addr: local.into(),
        local_port: port,
        remote_addr: remote.into(),
        remote_port,
        state: if listening { "LISTEN".into() } else { "ESTABLISHED".into() },
        listening,
        uid: 1000,
        inode: 1,
        pid: None,
        process: None,
        cmdline: None,
        exe: None,
    }
}

#[test]
fn a_connection_is_incoming_only_to_a_listener_of_its_own_protocol_family_and_address() {
    use scanner::modules::netwatch::came_in_to;
    let tcp_listener = socket("tcp", "0.0.0.0", 40000, "0.0.0.0", 0, true);
    let udp_listener = socket("udp", "0.0.0.0", 5353, "0.0.0.0", 0, true);
    let listeners = [&tcp_listener, &udp_listener];
    // an answer to a service of ours
    assert!(came_in_to(&listeners, &socket("tcp", "192.168.1.5", 40000, "203.0.113.9", 51234, false)));
    // a program that connects out from a port that only another protocol listens on
    assert!(!came_in_to(&listeners, &socket("udp", "192.168.1.5", 40000, "203.0.113.9", 4444, false)));
    assert!(!came_in_to(&listeners, &socket("tcp", "192.168.1.5", 5353, "203.0.113.9", 4444, false)));
    // a listener on one address does not serve another
    let on_one = socket("tcp", "192.168.1.5", 8000, "0.0.0.0", 0, true);
    assert!(came_in_to(&[&on_one], &socket("tcp", "192.168.1.5", 8000, "203.0.113.9", 1, false)));
    assert!(!came_in_to(&[&on_one], &socket("tcp", "10.0.0.2", 8000, "203.0.113.9", 1, false)));
    // IPv6: the wildcard serves both, an IPv4 wildcard only IPv4
    let v6_any = socket("tcp6", "::", 9000, "::", 0, true);
    assert!(came_in_to(&[&v6_any], &socket("tcp6", "::ffff:192.168.1.5", 9000, "::ffff:203.0.113.9", 1, false)));
    assert!(came_in_to(&[&v6_any], &socket("tcp6", "2001:db8::5", 9000, "2001:db8::9", 1, false)));
    let v4_any = socket("tcp", "0.0.0.0", 9100, "0.0.0.0", 0, true);
    assert!(!came_in_to(&[&v4_any], &socket("tcp6", "2001:db8::5", 9100, "2001:db8::9", 1, false)));
}

/// A TCP listener on local port 40000 (any address).
fn listener_40000() -> String {
    "   9: 00000000:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 800 1 0 100 0 0 10 0\n"
        .to_string()
}

#[test]
fn an_outgoing_udp_connection_from_the_port_of_a_tcp_listener_is_still_unusual() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    program(root, MIRAI, 1);
    process(root, 700, 0, MIRAI, "/bin/busybox", &[901]);
    tcp(root, &[listener_40000()]);
    // UDP from 10.0.0.20:40000 to the server
    write(
        root,
        "/proc/net/udp",
        format!("header\n   0: 1400000A:9C40 {SERVER}:115C 01 00000000:00000000 00:00000000 00000000     0        0 901 2 0 0\n"),
    );
    let report = scan(root);
    let outbound = of(&report, "NET-OUTBOUND-UNUSUAL");
    assert_eq!(outbound.len(), 1, "{:#?}", report.findings.iter().map(|f| (&f.rule, &f.title)).collect::<Vec<_>>());
    assert!(outbound[0].evidence.contains("198.51.100.7"), "{:?}", outbound[0].evidence);
}

#[test]
fn an_answer_over_tcp_to_a_tcp_listener_is_not_unusual() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    program(root, MIRAI, 1);
    process(root, 700, 0, MIRAI, "/bin/busybox", &[901]);
    // connection 0 leaves from local port 40000, which a TCP listener serves
    tcp(root, &[listener_40000(), connection(0, SERVER, 51234, 901)]);
    let report = scan(root);
    assert!(of(&report, "NET-OUTBOUND-UNUSUAL").is_empty(), "{:#?}", of(&report, "NET-OUTBOUND-UNUSUAL"));
}

/// `count` unanswered attempts to 51.161.143.1..count, port 22, from one program.
fn ssh_sweep(root: &Path, count: u8, exe: &str) {
    program(root, exe, 2);
    process(root, 710, 1000, exe, exe, &(1..=u64::from(count)).map(|n| 5000 + n).collect::<Vec<_>>());
    let rows: Vec<String> = (1..=count)
        .map(|n| {
            format!("   {n}: 1400000A:{:04X} {n:02X}8FA133:0016 02 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0 100 0 0 10 0\n", 41_000 + u16::from(n), 5000 + u64::from(n))
        })
        .collect();
    tcp(root, &rows);
}

#[test]
fn a_program_trying_ssh_on_many_addresses_is_a_sweep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    ssh_sweep(root, 30, "/home/anna/Downloads/xor.x86");
    let report = scan(root);
    let sweep = one(&report, "NET-OUTBOUND-SWEEP");
    assert_eq!(sweep.severity, Severity::High, "{sweep:?}");
    assert!(sweep.title.contains("30 different internet addresses on port 22"), "{}", sweep.title);
}

#[test]
fn a_few_ssh_connections_or_an_installed_program_are_not_a_high_sweep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    ssh_sweep(root, 5, "/home/anna/Downloads/xor.x86");
    assert!(of(&scan(root), "NET-OUTBOUND-SWEEP").is_empty());
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    ssh_sweep(root, 30, "/usr/bin/python3.13");
    let report = scan(root);
    assert_eq!(one(&report, "NET-OUTBOUND-SWEEP").severity, Severity::Low);
}

/// `count` connections in `state` to different addresses on `port`, from one program.
fn sweep_rows(root: &Path, count: u8, port: u16, state: &str, exe: &str) {
    process(root, 710, 1000, exe, exe, &(1..=u64::from(count)).map(|n| 5000 + n).collect::<Vec<_>>());
    let rows: Vec<String> = (1..=count)
        .map(|n| {
            format!("   {n}: 1400000A:{:04X} {n:02X}8FA133:{port:04X} {state} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0 100 0 0 10 0\n", 41_000 + u16::from(n), 5000 + u64::from(n))
        })
        .collect();
    tcp(root, &rows);
}

#[test]
fn a_sweep_is_high_only_when_most_attempts_go_unanswered() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // answered connections to many peers on one port, from a program of a Flatpak: Medium
    sweep_rows(root, 25, 6881, "01", "/app/bin/x");
    let report = scan(root);
    assert_eq!(one(&report, "NET-OUTBOUND-SWEEP").severity, Severity::Medium);
    // 25 unanswered attempts on port 22 from a program in /tmp: High
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    sweep_rows(root, 25, 22, "02", "/tmp/x");
    let report = scan(root);
    assert_eq!(one(&report, "NET-OUTBOUND-SWEEP").severity, Severity::High);
}

/// Connection rows in `state` on `port`: the remote address of host `n` is `n:02X` then `tail`
/// (little-endian: 51.161.143.n is `8FA133`; 10.1.1.n is `01010A`), the socket inode `base + n`.
fn rows(hosts: std::ops::RangeInclusive<u8>, tail: &str, port: u16, state: &str, base: u64) -> Vec<String> {
    hosts
        .map(|n| {
            format!("   {n}: 1400000A:{:04X} {n:02X}{tail}:{port:04X} {state} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0 100 0 0 10 0\n", 41_000 + u16::from(n) + (base as u16 % 1000), base + u64::from(n))
        })
        .collect()
}

fn inodes(hosts: std::ops::RangeInclusive<u8>, base: u64) -> Vec<u64> {
    hosts.map(|n| base + u64::from(n)).collect()
}

#[test]
fn two_programs_of_one_name_do_not_add_up_to_a_sweep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    process(root, 710, 1000, "/tmp/a/x", "/tmp/a/x", &inodes(1..=12, 5000));
    process(root, 711, 1000, "/tmp/b/x", "/tmp/b/x", &inodes(13..=24, 6000));
    let all = [rows(1..=12, "8FA133", 22, "02", 5000), rows(13..=24, "8FA133", 22, "02", 6000)].concat();
    tcp(root, &all);
    assert!(of(&scan(root), "NET-OUTBOUND-SWEEP").is_empty());
}

#[test]
fn one_program_under_four_names_is_one_sweep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    let mut all = Vec::new();
    for (k, name) in ["alpha", "beta", "gamma", "delta"].iter().enumerate() {
        let pid = 710 + k as u32;
        let (from, to) = (1 + 6 * k as u8, 6 + 6 * k as u8);
        process(root, pid, 1000, "/tmp/x", "/tmp/x", &inodes(from..=to, 5000));
        write(
            root,
            &format!("/proc/{pid}/stat"),
            format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
        );
        all.extend(rows(from..=to, "8FA133", 22, "02", 5000));
    }
    tcp(root, &all);
    let report = scan(root);
    let sweep = one(&report, "NET-OUTBOUND-SWEEP");
    assert_eq!(sweep.severity, Severity::High);
    // the four processes are one program: the 24 addresses of all of them are counted together
    assert!(sweep.title.contains("24 different internet addresses"), "{}", sweep.title);
}

#[test]
fn private_connections_on_the_same_port_do_not_hide_a_sweep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    let mut all = inodes(1..=25, 5000);
    all.extend(inodes(1..=40, 7000));
    process(root, 710, 1000, "/tmp/x", "/tmp/x", &all);
    let rows = [rows(1..=25, "8FA133", 22, "02", 5000), rows(1..=40, "01010A", 22, "01", 7000)].concat();
    tcp(root, &rows);
    assert_eq!(one(&scan(root), "NET-OUTBOUND-SWEEP").severity, Severity::High);
}

#[test]
fn one_file_under_two_paths_is_one_program_by_the_identity_the_scan_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    // a program and a second path to the very same file (a link, as a container or namespace may show)
    program(root, "/tmp/a/x", 3);
    process(root, 710, 1000, "/tmp/a/x", "/tmp/a/x", &inodes(1..=12, 5000));
    fs::create_dir_all(root.join("tmp/b")).expect("mkdir");
    symlink("../a/x", root.join("tmp/b/x")).expect("link");
    process(root, 711, 1000, "/tmp/b/x", "/tmp/b/x", &inodes(13..=24, 6000));
    let all = [rows(1..=12, "8FA133", 22, "02", 5000), rows(13..=24, "8FA133", 22, "02", 6000)].concat();
    tcp(root, &all);
    let report = scan(root);
    assert!(
        one(&report, "NET-OUTBOUND-SWEEP").title.contains("24 different"),
        "{:?}",
        of(&report, "NET-OUTBOUND-SWEEP")
    );
}
