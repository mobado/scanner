//! Sockets without an owner are confirmed before they are reported: on the running system the
//! processes are read before the socket tables, and a socket opened in between looked as if no
//! process held it (a High finding at the first look in 0.40.69). The looks compare what a socket is
//! (protocol, address, port), not only its inode.

use scanner::modules::net_proc::orphans::{by_identity, confirm, Confirmed, LOOKS};
use std::collections::BTreeMap;
use std::time::Duration;

type Key = (&'static str, &'static str, u16);
const SSH: Key = ("tcp", "0.0.0.0", 22);
const HIDDEN: Key = ("tcp", "0.0.0.0", 4444);

/// The looks a test gives, one map per look after the scan's own.
fn looks(maps: Vec<Vec<(Key, Option<u32>)>>) -> impl FnMut() -> Option<BTreeMap<Key, Option<u32>>> {
    let mut maps = maps.into_iter();
    move || maps.next().map(by_identity)
}

#[test]
fn an_owner_that_turns_up_in_a_later_look_is_judged_with_it() {
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![(SSH, Some(812))]]));
    assert_eq!(got, Confirmed { unowned: vec![], owned: vec![(SSH, 812)], gone: 0 });
    // also only in the last look
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![(SSH, None)], vec![(SSH, Some(812))]]));
    assert_eq!(got.owned, vec![(SSH, 812)]);
}

#[test]
fn a_socket_closed_in_the_meantime_is_left_out() {
    let got = confirm(vec![SSH], Duration::ZERO, looks(vec![vec![]]));
    assert_eq!(got, Confirmed { unowned: vec![], owned: vec![], gone: 1 });
}

#[test]
fn a_socket_without_an_owner_in_every_look_is_reported() {
    assert_eq!(LOOKS, 3);
    let calls = std::cell::Cell::new(0);
    let got = confirm(vec![HIDDEN], Duration::ZERO, || {
        calls.set(calls.get() + 1);
        Some(by_identity([(HIDDEN, None::<u32>), (SSH, Some(812))]))
    });
    assert_eq!(got.unowned, vec![HIDDEN]);
    assert_eq!(calls.get(), LOOKS - 1, "the scan's own reading is the first look");
}

#[test]
fn a_port_whose_socket_is_replaced_stays_without_an_owner() {
    // the hidden process closes its socket and opens another on the same port: another inode, the
    // same protocol, address and port; and one owned socket beside it does not hide it
    let mut inode = 100u64;
    let got = confirm(vec![HIDDEN], Duration::ZERO, || {
        inode += 1;
        let sockets = [((HIDDEN, inode), None), ((HIDDEN, inode + 1000), Some(900u32))];
        Some(by_identity(sockets.into_iter().map(|((key, _), owner)| (key, owner))))
    });
    assert_eq!(got.unowned, vec![HIDDEN]);
    assert!(got.owned.is_empty());
}

#[test]
fn a_look_that_fails_leaves_the_socket_reported_as_before() {
    let got = confirm(vec![HIDDEN], Duration::ZERO, || None::<BTreeMap<Key, Option<u32>>>);
    assert_eq!(got.unowned, vec![HIDDEN]);
}

mod builtin_ports {
    use scanner::config::Config;
    use scanner::report::Report;
    use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    fn write(root: &Path, abs: &str, content: &str) {
        let p = root.join(abs.trim_start_matches('/'));
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(p, content).expect("write");
    }

    const HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    /// A listener on `port` with this inode, as /proc/net/tcp shows it.
    fn listener(n: usize, port: u16, inode: u64) -> String {
        format!("   {n}: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0 100 0 0 10 0\n")
    }

    fn scan(root: &Path, cfg: &Config) -> Report {
        let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
        run_scan(&SysRoot::new(root), cfg, &opts, &|_| {})
    }

    fn orphans(report: &Report) -> Vec<(String, Severity)> {
        report
            .findings
            .iter()
            .filter(|f| f.rule == "NET-ORPHAN-LISTEN")
            .map(|f| (f.title.clone(), f.severity))
            .collect()
    }

    /// The built-in ports hold for packaged programs only; a listener without an owner could be a
    /// hidden process on tcp/22 or KDE Connect's tcp/1714-1764, and 0.40.69 said nothing.
    #[test]
    fn a_listener_without_an_owner_on_a_built_in_port_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            "/proc/net/tcp",
            &format!("{HEADER}{}{}{}", listener(0, 22, 9001), listener(1, 1716, 9002), listener(2, 2049, 9003)),
        );
        let mut cfg = Config::default();
        // the person's own port: the kernel's NFS server has no process
        cfg.allowed_listen_ports.push("tcp/2049".into());
        let found = orphans(&scan(root, &cfg));
        for port in [22, 1716] {
            assert!(
                found.iter().any(|(t, s)| t.ends_with(&format!("tcp/{port}")) && *s == Severity::High),
                "tcp/{port}: {found:?}"
            );
        }
        assert!(!found.iter().any(|(t, _)| t.ends_with("tcp/2049")), "{found:?}");
    }

    #[test]
    fn a_packaged_program_on_a_built_in_port_stays_quiet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/proc/net/tcp", &format!("{HEADER}{}", listener(0, 22, 9001)));
        write(
            root,
            "/var/lib/dpkg/status",
            "Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0\nArchitecture: amd64\n\n",
        );
        write(root, "/var/lib/dpkg/info/openssh-server.list", "/usr/sbin/sshd\n");
        let pid = 812;
        write(
            root,
            &format!("/proc/{pid}/stat"),
            &format!("{pid} (sshd) S 1 0 0 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
        );
        write(
            root,
            &format!("/proc/{pid}/status"),
            &format!("Name:\tsshd\nTgid:\t{pid}\nPPid:\t1\nUid:\t0\t0\t0\t0\n"),
        );
        write(root, &format!("/proc/{pid}/cmdline"), "/usr/sbin/sshd\0-D\0");
        symlink("/usr/sbin/sshd", root.join(format!("proc/{pid}/exe"))).expect("exe");
        fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
        symlink("socket:[9001]", root.join(format!("proc/{pid}/fd/3"))).expect("socket");
        let report = scan(root, &Config::default());
        assert!(orphans(&report).is_empty(), "{:?}", report.findings);
        assert!(
            !report.findings.iter().any(|f| f.severity >= Severity::Medium && f.title.contains("22")),
            "{:?}",
            report.findings
        );
    }
}
