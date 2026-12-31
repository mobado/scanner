//! An established connection to an address of the internet that no process holds: a process hidden
//! by a rootkit talking to its owner. Reported as listeners without an owner are (NET-ORPHAN-LISTEN):
//! as root only, and on the running system only when it is still without an owner in three looks a
//! second apart; one whose owner turns up is judged with it, one that closes is left out. The
//! kernel's own clients (NFS, CIFS; WireGuard is UDP) and connections that are closing stay out.

use scanner::config::Config;
use scanner::modules::net_proc::orphans::{by_identity, confirm, Confirmed};
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::Duration;

const RULE: &str = "NET-ORPHAN-CONN";
const HEADER: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// A /proc/net/tcp line from 10.0.2.15:40000+n to `remote` (as /proc writes it) in `state`.
fn connection(n: usize, remote: &str, state: &str, inode: u64) -> String {
    format!("   {n}: 0F02000A:{:04X} {remote} {state} 00000000:00000000 00:00000000 00000000     0        0 {inode} 2 0 0\n", 40000 + n)
}

/// 185.237.182.250 port 443, 192.168.1.10 port 443, and the same public address on other ports.
const PUBLIC_443: &str = "FAB6EDB9:01BB";
const PRIVATE_443: &str = "0A01A8C0:01BB";
const PUBLIC_NFS: &str = "FAB6EDB9:0801";
const PUBLIC_SMB: &str = "FAB6EDB9:01BD";

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn found(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == RULE).map(|f| (f.severity, f.evidence.clone())).collect()
}

#[test]
fn a_connection_to_the_internet_that_no_process_holds_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/net/tcp", &format!("{HEADER}{}", connection(0, PUBLIC_443, "01", 9100)));
    let got = found(&scan(root));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, Severity::High);
    assert!(got[0].1.contains("185.237.182.250:443"), "{}", got[0].1);
}

#[test]
fn private_closing_kernel_and_owned_connections_stay_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let lines = [
        connection(0, PRIVATE_443, "01", 9101),
        // FIN_WAIT1, TIME_WAIT, CLOSE_WAIT, LAST_ACK: closing
        connection(1, PUBLIC_443, "04", 9102),
        connection(2, PUBLIC_443, "06", 0),
        connection(3, PUBLIC_443, "08", 9104),
        connection(4, PUBLIC_443, "09", 9105),
        // the kernel's own sockets have no inode
        connection(5, PUBLIC_443, "01", 0),
        // the kernel's NFS and CIFS clients, with their mounts
        connection(6, PUBLIC_NFS, "01", 9107),
        connection(7, PUBLIC_SMB, "01", 9108),
        // one that a process holds is judged with its owner
        connection(8, PUBLIC_443, "01", 9109),
    ];
    write(root, "/proc/net/tcp", &format!("{HEADER}{}", lines.concat()));
    write(
        root,
        "/proc/mounts",
        "server:/export /mnt/nfs nfs4 rw 0 0\n//server/share /mnt/smb cifs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n",
    );
    write(root, "/proc/self/mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:50 / /mnt/nfs rw - nfs4 server:/export rw\n31 22 0:51 / /mnt/smb rw - cifs //server/share rw\n");
    let pid = 812;
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} (curl) S 1 0 0 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(root, &format!("/proc/{pid}/status"), &format!("Name:\tcurl\nTgid:\t{pid}\nPPid:\t1\nUid:\t0\t0\t0\t0\n"));
    write(root, &format!("/proc/{pid}/cmdline"), "/usr/bin/curl\0https://example.org\0");
    write(root, "/usr/bin/curl", "\x7fELF");
    symlink("/usr/bin/curl", root.join(format!("proc/{pid}/exe"))).expect("exe");
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink("socket:[9109]", root.join(format!("proc/{pid}/fd/3"))).expect("socket");
    let got = found(&scan(root));
    assert!(got.is_empty(), "{got:?}");
}

/// The looks of the running system, by what a connection is (protocol, the two addresses).
#[test]
fn a_connection_that_gets_an_owner_or_closes_is_not_reported_and_one_that_stays_is() {
    type Key = (&'static str, &'static str, &'static str);
    let hidden: Key = ("tcp", "10.0.2.15:40000", "185.237.182.250:443");
    let other: Key = ("tcp", "10.0.2.15:40001", "185.237.182.250:443");
    let mut looks = vec![vec![(hidden, None)], vec![(hidden, Some(812u32))]].into_iter();
    assert_eq!(
        confirm(vec![hidden], Duration::ZERO, || looks.next().map(by_identity)),
        Confirmed { unowned: vec![], owned: vec![(hidden, 812)], gone: 0 }
    );
    let mut looks = vec![vec![(other, None::<u32>)]].into_iter();
    assert_eq!(confirm(vec![hidden], Duration::ZERO, || looks.next().map(by_identity)).gone, 1);
    let got = confirm(vec![hidden], Duration::ZERO, || Some(by_identity([(hidden, None::<u32>)])));
    assert_eq!(got.unowned, vec![hidden]);
}
