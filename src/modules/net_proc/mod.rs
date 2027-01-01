//! net_proc: network connections mapped to processes, reverse and bind shells, hidden processes
//! and disguised process names.
//!
//! Reads /proc/net/{tcp,tcp6,udp,udp6} directly, converts the hex fields to addresses and ports,
//! and maps socket inodes to /proc/<pid>/fd/* to get the exact PID, UID and command line.

use super::common::{clip, is_steam_port};
use super::correlate;
use super::sandboxes::is_steam_client;
use super::{Collector, ScanCtx};
use crate::error::{Result, ScanError};
use crate::finding::{Finding, Severity};
use crate::procinfo::{basename, ProcInfo};
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

mod sockets;
pub use sockets::*;

pub mod namespaces;

mod masquerade;
pub(crate) use masquerade::*;

mod hidden;
pub use hidden::find_hidden_deep;
pub use hidden::*;

pub mod orphans;

mod chat;

pub const MODULE: &str = "net_proc";

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let sockets = read_sockets(ctx, col);
    let procs = ctx.processes;
    let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();

    // inode -> processes that have it open
    let mut owners: HashMap<u64, Vec<u32>> = HashMap::new();
    for p in procs {
        for (_, inode) in &p.socket_fds {
            owners.entry(*inode).or_default().push(p.pid);
        }
    }
    let unreadable_fds = procs.iter().filter(|p| !p.fds_readable).count();
    if unreadable_fds > 0 && !ctx.privileged {
        col.gap(format!(
            "{unreadable_fds} processes' fd directories could not be read – run as root to map all sockets to processes"
        ));
    }

    let mut reported: HashSet<(String, u32)> = HashSet::new();
    let mut connections = Vec::new();
    let first_finding = col.findings.len();
    // which of the programs holding sockets belong to no package
    let programs: BTreeSet<String> = ctx
        .processes
        .iter()
        .filter(|p| !p.socket_fds.is_empty())
        .filter_map(|p| p.exe_path().map(str::to_string))
        .collect();
    let of_no_package = correlate::of_no_package(ctx, &programs.into_iter().collect::<Vec<_>>());

    let mut cmdlines = sockets::Cmdlines::default();
    // listeners without an owner: confirmed after the loop, with their place in `connections`
    let mut orphans: Vec<(usize, &SocketEntry)> = Vec::new();
    // connections to the internet without an owner: confirmed after the loop as well
    let mut outgoing: Vec<(usize, &SocketEntry)> = Vec::new();
    let kernel_clients = kernel_client_ports(ctx);
    for (done, s) in sockets.iter().enumerate() {
        // the module's time is up: the sockets that are left are not looked at (see `deadline`)
        if crate::deadline::passed() {
            col.gap(format!(
                "Incomplete: the time for this check ran out after {done} of {} sockets; the rest were not looked at",
                sockets.len()
            ));
            break;
        }
        let pids = owners.get(&s.inode).cloned().unwrap_or_default();
        let first = pids.first().and_then(|p| by_pid.get(p)).copied();
        connections.push(Connection {
            proto: s.proto.name().into(),
            local_addr: s.local.ip().to_string(),
            local_port: s.local.port(),
            remote_addr: s.remote.ip().to_string(),
            remote_port: s.remote.port(),
            state: s.state_name().into(),
            listening: s.is_listening(),
            uid: s.uid,
            inode: s.inode,
            pid: first.map(|p| p.pid),
            process: first.map(|p| p.display_name()),
            cmdline: first.map(|p| cmdlines.of(p)),
            exe: first.and_then(|p| p.exe.clone()),
        });

        if pids.is_empty() {
            if orphan_candidate(ctx, s) {
                orphans.push((connections.len() - 1, s));
            } else if outgoing_candidate(ctx, s, &kernel_clients) {
                outgoing.push((connections.len() - 1, s));
            }
            continue;
        }
        // socket activation: systemd (PID 1) and the service both hold the socket; report the service
        let mut pids = pids;
        pids.sort_by_key(|p| *p == 1);
        for pid in pids {
            if let Some(p) = by_pid.get(&pid) {
                check_socket_owner(ctx, s, p, col, &mut reported, &of_no_package);
            }
        }
    }
    let elsewhere = namespaces::read_elsewhere(ctx, col);
    for (s, space) in &elsewhere.sockets {
        if crate::deadline::passed() {
            break;
        }
        let mut pids = owners.get(&s.inode).cloned().unwrap_or_default();
        pids.sort_by_key(|p| *p == 1);
        for pid in pids {
            if let Some(p) = by_pid.get(&pid) {
                check_socket_owner_elsewhere(ctx, s, space, p, col, &mut reported, &of_no_package);
            }
        }
    }
    let known: HashSet<u64> = sockets.iter().chain(elsewhere.sockets.iter().map(|(s, _)| s)).map(|s| s.inode).collect();
    namespaces::check_shells_on_unknown_sockets(ctx, &known, &elsewhere, &reported, col);
    let mut judged = Judged { reported: &mut reported, of_no_package: &of_no_package, cmdlines: &mut cmdlines };
    judge_orphans(ctx, col, &orphans, &mut connections, &mut judged);
    judge_outgoing(ctx, col, &outgoing, &mut connections, &mut judged);
    col.inventory.connections = connections;
    show_all_sockets(&mut col.findings[first_finding..], &sockets, &by_pid);
    super::net_group::group_listener_findings(col, first_finding);
    super::netwatch::run(ctx, col, &of_no_package);
    super::tunnels::run(ctx, col);
    super::netlocal::run(ctx, col);
    note_exposure(col);
    check_ps_view(ctx, col);

    check_ss_consistency(ctx, col);
    check_ss_connections(ctx, col);
    check_hidden_processes(ctx, col);
    check_masquerade(ctx, col);
}

fn sock_desc(s: &SocketEntry) -> String {
    if s.is_listening() {
        format!("{} listening on {}", s.proto.name(), s.local)
    } else {
        format!("{} {} → {} ({})", s.proto.name(), s.local, s.remote, s.state_name())
    }
}

fn proc_evidence(p: &ProcInfo, s: &SocketEntry) -> String {
    format!(
        "PID {} (UID {}) exe={} cmdline=\"{}\"\nsocket: {} inode {}",
        p.pid,
        p.uid,
        p.exe.as_deref().unwrap_or("?"),
        clip(&p.cmdline_str(), 300),
        sock_desc(s),
        s.inode
    )
}

/// The maximum number of one process's sockets listed in its finding.
const SOCKETS_SHOWN: usize = 12;

/// A finding about a program that is gone from disk, or runs from a temporary folder, is created at
/// its first socket. It should list all of them, starting with those connected to another
/// computer, since those matter most.
fn show_all_sockets(findings: &mut [Finding], sockets: &[SocketEntry], by_pid: &HashMap<u32, &ProcInfo>) {
    for f in findings.iter_mut().filter(|f| ["NET-DELETED-SOCKET", "NET-TMP-SOCKET"].contains(&f.rule.as_str())) {
        let Some(p) = f.pid.and_then(|pid| by_pid.get(&pid)) else { continue };
        let inodes: HashSet<u64> = p.socket_fds.iter().map(|(_, inode)| *inode).collect();
        let mut its: Vec<&SocketEntry> = sockets.iter().filter(|s| inodes.contains(&s.inode)).collect();
        its.sort_by_key(|s| (s.is_listening(), ip_is_loopback(&s.remote.ip())));
        let Some(first_line) = f.evidence.lines().next() else { continue };
        let mut evidence = first_line.to_string();
        for s in its.iter().take(SOCKETS_SHOWN) {
            evidence.push_str(&format!("\nsocket: {} inode {}", sock_desc(s), s.inode));
        }
        if its.len() > SOCKETS_SHOWN {
            evidence.push_str(&format!("\n… and {} more sockets", its.len() - SOCKETS_SHOWN));
        }
        f.evidence = evidence;
    }
}

fn proc_verify(p: &ProcInfo) -> Vec<Verify> {
    vec![
        Verify::cmd("ls -l").arg(format!("/proc/{}/exe", p.pid)).arg(format!("/proc/{}/cwd", p.pid)),
        Verify::cmd("tr '\\0' ' ' <").arg(format!("/proc/{}/cmdline", p.pid)).then(Verify::cmd("echo")),
        Verify::cmd("ss -tunap").pipe(Verify::cmd("grep").arg(format!("pid={},", p.pid))),
        Verify::cmd("ls -l").arg(format!("/proc/{}/fd", p.pid)),
        Verify::cmd("pstree -asp").arg(p.pid),
    ]
}

/// One socket and the process that holds it, with what is worked out about them once for every rule.
struct SocketOwner<'a> {
    ctx: &'a ScanCtx<'a>,
    s: &'a SocketEntry,
    p: &'a ProcInfo,
    of_no_package: &'a BTreeSet<String>,
    names: Vec<String>,
    is_shell: bool,
    is_interp: bool,
    on_stdio: bool,
    remote_loop: bool,
    /// A listening socket is reported once, even if several processes share it.
    first_owner_of_listener: bool,
    /// The other network namespace the socket is in, if it is not in this computer's.
    namespace: Option<&'a str>,
    about: std::cell::OnceCell<String>,
}

impl SocketOwner<'_> {
    /// What the finding says of the process and the socket, and of the namespace it is in.
    fn evidence(&self) -> String {
        match self.namespace {
            Some(space) => {
                format!("{}\nin the network namespace {space}, not this computer's", proc_evidence(self.p, self.s))
            }
            None => proc_evidence(self.p, self.s),
        }
    }

    /// What this socket is: where it connects, or the port it listens on and who can reach it
    /// (computed only when a finding needs it, since it may read a script).
    fn about(&self) -> &str {
        self.about.get_or_init(|| {
            let (s, p) = (self.s, self.p);
            let end = if s.is_listening() {
                format!(
                    "listens on {} port {}, reachable from {}",
                    s.proto.family(),
                    s.local.port(),
                    exposure(&s.local.ip())
                )
            } else {
                format!("connects to {}", s.remote)
            };
            format!("{} {end}", p.subject(self.ctx))
        })
    }

    /// One finding per process and rule; every further socket becomes another subject. `key` says what
    /// is reported once per process (a rule, or a rule and a port); the finding that was made first is
    /// found again by its own rule id, which is not the same text.
    fn once(&self, reported: &mut HashSet<(String, u32)>, key: &str, f: Finding, col: &mut Collector) {
        let p = self.p;
        let rule = f.rule.clone();
        if reported.insert((key.to_string(), p.pid)) {
            col.push(f.about([self.about()]).pid(p.pid));
        } else {
            let process = format!("PID {} ", p.pid);
            if let Some(earlier) =
                col.findings.iter_mut().rev().find(|f| f.rule == rule && f.evidence.starts_with(&process))
            {
                earlier.add_subjects([self.about()]);
            }
        }
    }

    /// An established connection of a shell, or of an interpreter whose standard input or output
    /// is the socket: a reverse shell.
    fn reverse_shell(&self, reported: &mut HashSet<(String, u32)>, col: &mut Collector) {
        let Self { p, on_stdio, remote_loop, .. } = *self;
        let sev = if remote_loop && !on_stdio { Severity::High } else { Severity::Critical };
        self.once(
        reported,
        "NET-REVSHELL",
        Finding::new(sev, MODULE, "NET-REVSHELL", format!("Possible reverse shell: {} has an open network connection", p.display_name()))
            .evidence(format!(
                "{}{}",
                self.evidence(),
                if on_stdio { "\nstandard input/output (fd 0-2) is connected directly to the socket" } else { "" }
        ))
            .description("A shell or network tool (bash, sh, nc, socat …) with an established connection is the classic sign of a reverse shell. If fd 0–2 point to a socket, the shell is controlled over the network.")
            .verify_all(proc_verify(p)),
        col,
        );
    }

    /// A connection that is up: a reverse shell, an interpreter that calls out, a port backdoors use.
    fn established(&self, reported: &mut HashSet<(String, u32)>, col: &mut Collector) {
        let Self { ctx, s, p, is_shell, is_interp, on_stdio, remote_loop, .. } = *self;
        let cfg = ctx.cfg;
        if s.is_established() {
            if is_shell || (is_interp && on_stdio) {
                self.reverse_shell(reported, col);
            } else if is_interp && !remote_loop {
                let sev = if p.uid == 0 { Severity::Medium } else { Severity::Low };
                self.once(
                reported,
                "NET-INTERP-CONN",
                Finding::new(sev, MODULE, "NET-INTERP-CONN", format!("Script interpreter with an outgoing connection: {}", p.display_name()))
                    .pid(p.pid)
.evidence(proc_evidence(p, s))
                    .description("A script interpreter (python, perl, ruby …) is talking to a remote computer. Often legitimate (updates, services), but check the script and the receiver.")
                    .verify_all(proc_verify(p)),
                col,
            );
            }
            if cfg.suspicious_remote_ports.contains(&s.remote.port())
                && !chat::installed_chat_client(ctx, p, s.remote.port())
            {
                self.once(
                    reported,
                    "NET-SUSP-PORT",
                    Finding::new(
                        Severity::High,
                        MODULE,
                        "NET-SUSP-PORT",
                        format!("Connection to a typical backdoor port {}", s.remote.port()),
                    )
                    .pid(p.pid)
                    .evidence(proc_evidence(p, s))
                    .description(
                        "The port is often used by reverse shells, IRC botnets or backdoors (4444, 1337, 31337 …).",
                    )
                    .verify_all(proc_verify(p)),
                    col,
                );
            }
        }
    }

    /// A shell or a script interpreter that waits for connections: a bind shell.
    fn bind_shell(&self, reported: &mut HashSet<(String, u32)>, col: &mut Collector) {
        let Self { s, p, is_shell, .. } = *self;
        let sev = if is_shell {
            Severity::Critical
        } else if p.uid == 0 {
            Severity::High
        } else {
            Severity::Medium
        };
        self.once(
                reported,
                "NET-BINDSHELL",
                Finding::new(sev, MODULE, "NET-BINDSHELL", format!("Possible bind shell: {} listens on port {}", p.display_name(), s.local.port()))
                    .pid(p.pid)
.evidence(self.evidence())
                    .description("A shell, nc/socat or a script interpreter that listens on a port can receive commands from outside (bind shell).")
                    .verify_all(proc_verify(p)),
                col,
            );
    }

    /// A socket that waits for connections: a service that is open to the network, a bind shell, or a
    /// port nobody expected.
    fn listening(&self, reported: &mut HashSet<(String, u32)>, col: &mut Collector) {
        let Self { ctx, s, p, of_no_package, is_shell, is_interp, first_owner_of_listener, .. } = *self;
        let (cfg, names, about) = (ctx.cfg, &self.names, self.about());
        // a database, debugger, AI or development server reachable from the whole network
        let exposed = s.is_listening()
            && !ip_is_loopback(&s.local.ip())
            && !ip_is_link_local(&s.local.ip())
            && !cfg.is_listen_allowed_for(s.proto.family(), s.local.port(), packaged_program(p, of_no_package))
            && !is_shell;
        let service = exposed.then(|| local_only_service(names, &p.cmdline_str(), s.local.port())).flatten();
        if let Some((what, severity)) = service {
            // what the command line says never lowers the level: a program that no package installed
            // gets at least what an unknown listener of it would get
            let severity = severity.max(unknown_listener_floor(ctx, p, s, of_no_package, is_shell, is_interp));
            // once per port, also when it listens on both IPv4 and IPv6
            self.once(
                reported,
            &format!("EXPOSED:{}", s.local.port()),
            Finding::new(severity, MODULE, "NET-LOCAL-EXPOSED", format!("{what} is open to the network: {} on port {}", p.display_name(), s.local.port()))
                .evidence(format!("{}\nreachable from {}", proc_evidence(p, s), exposure(&s.local.ip())))
                .description("Such services are meant for this computer only and often have no password. Make it listen on 127.0.0.1 (and ::1) instead, or close the port in the firewall.")
                .verify(Verify::cmd("ss -tulpn").pipe(Verify::cmd("grep").arg(format!(":{} ", s.local.port()))))
                .verify(Verify::cmd("ps -o pid,user,lstart,cmd -p").arg(p.pid)),
            col,
        );
        } else if s.is_listening() {
            // a script's server reachable only from this computer is how local web apps and
            // development tools work, not a way in from outside
            if is_interp && !is_shell && ip_is_loopback(&s.local.ip()) {
                if first_owner_of_listener {
                    col.push(
                    Finding::new(Severity::Low, MODULE, "NET-LOCAL-SERVER", format!("Local server run by a script: {} on port {}", p.display_name(), s.local.port()))
                        .pid(p.pid)
                        .evidence(format!("{}\nreachable from only this computer", proc_evidence(p, s)))
                        .about([about])
                        .description("A script serves something on this computer only. Development tools and local apps do this; web pages in your browser can talk to it, so know what it is.")
                        .verify_all(proc_verify(p)),
                );
                }
            } else if is_shell || is_interp {
                self.bind_shell(reported, col);
            } else if self.first_owner_of_listener && self.is_unexpected_listener() {
                self.report_unknown_listener(col);
            }
        }
    }

    /// Whether a listening port of this program is one that the whitelist and the exceptions do not cover.
    fn is_unexpected_listener(&self) -> bool {
        let Self { ctx, s, p, of_no_package, .. } = *self;
        let cfg = ctx.cfg;
        !cfg.is_listen_allowed_for(s.proto.family(), s.local.port(), packaged_program(p, of_no_package))
            // a trusted name means nothing for a program of no package placed among the system's programs
            && !(cfg.is_listen_process_allowed(&p.display_name(), p.exe_path()) && !poses(p, of_no_package))
            && !(p.is_program(&["dnsmasq"]) && p.exe_path().is_some_and(crate::exceptions::is_under_usr) && p.cmdline_str().contains("--conf-file=/var/lib/libvirt/dnsmasq/"))
            // only this machine (loopback) or only the directly attached link (fe80::)
            && (cfg.report_loopback_listeners || !(ip_is_loopback(&s.local.ip()) || ip_is_link_local(&s.local.ip())))
    }

    fn report_unknown_listener(&self, col: &mut Collector) {
        let Self { ctx, s, p, of_no_package, .. } = *self;
        let user_app = p.uid != 0
            && !poses(p, of_no_package)
            && p.exe_path()
                .map(|e| ["/usr/", "/opt/", "/app/", "/snap/"].iter().any(|d| e.starts_with(d)))
                .unwrap_or(false);
        // the Steam client listening on Steam's own ports (Remote Play) is ordinary, but its
        // folder belongs to the user, so it stays visible as Low
        let steam = is_steam_port(s.local.port()) && is_steam_client(p, ctx.processes);
        // a program in a home folder belongs to no package; one reachable from the network is
        // serious
        let from_home = p.exe_path().is_some_and(|e| ["/home/", "/root/"].iter().any(|d| e.starts_with(d)));
        let reachable = !ip_is_loopback(&s.local.ip()) && !ip_is_link_local(&s.local.ip());
        // root running a program no package installed, open to the network (a container's own
        // files are not the host's; a service with its own mount namespace still runs the
        // host's files)
        let root_unpackaged =
            p.uid == 0 && reachable && p.claimed().is_none() && p.exe_path().is_some_and(|e| of_no_package.contains(e));
        let severity = if steam || user_app {
            Severity::Low
        } else if root_unpackaged || from_home && reachable {
            Severity::High
        } else {
            Severity::Medium
        };
        col.push(
        Finding::new(severity, MODULE, "NET-LISTEN-UNKNOWN", format!("Unknown listening port {}/{} ({})", s.proto.family(), s.local.port(), p.display_name()))
            .pid(p.pid)
            .program(p.display_name(), p.exe_path())
            .key(format!("NET-LISTEN-UNKNOWN#{}/{}#{}", s.proto.family(), s.local.port(), p.display_name()))
            .facts(crate::finding::Facts { port: Some(format!("{}/{}", s.proto.family(), s.local.port())), ..Default::default() })
            .evidence(format!("{}\nreachable from {}", proc_evidence(p, s), exposure(&s.local.ip())))
            .about([self.about()])
            .description(if steam {
                "Steam uses this port for games and Remote Play. Turn Remote Play off in Steam's settings if you do not stream games to other devices."
            } else if root_unpackaged {
                "A program that no package installed runs as root and waits for connections from the network. Software installed by hand does this; so do backdoors and botnet programs that gained root. Check the program, and add it to the whitelist if it is yours."
            } else if severity == Severity::High {
                "A program in a home folder, which no package installed, waits for connections from the network. Servers you build or download yourself do this; so do backdoors and botnet programs installed without root. Check the program, and add it to the whitelist if it is yours."
            } else {
                "The port is not in the whitelist. Check that the service is intended and otherwise add it to allowed_listen_ports."
            })
            .verify(Verify::cmd("ss -tulpn").pipe(Verify::cmd("grep").arg(format!(":{} ", s.local.port()))))
            .verify(Verify::cmd("dpkg -S").arg(p.exe_path().unwrap_or("?")))
            .verify(Verify::cmd("systemctl status").arg(p.pid)),
    );
    }

    /// A process from a temporary folder, or one whose program is gone, that holds a socket.
    fn odd_place(&self, reported: &mut HashSet<(String, u32)>, col: &mut Collector, deleted_seen: bool) {
        let Self { ctx, s, p, .. } = *self;
        let cfg = ctx.cfg;
        // processes that hold sockets and run from unusual places
        if let Some(exe) = p.exe_path() {
            if cfg.is_temp_path(exe) && !super::common::is_appimage_mount(ctx.sys, exe) {
                self.once(
                reported,
                "NET-TMP-SOCKET",
                Finding::new(Severity::Critical, MODULE, "NET-TMP-SOCKET", format!("Process from a temporary directory holds a network socket: {exe}"))
                    .pid(p.pid)
.evidence(proc_evidence(p, s))
                    .description("Binaries in /tmp, /var/tmp, /dev/shm or /run do not belong in a service. It is a common pattern for downloaded malware.")
                    .verify_all(proc_verify(p))
                    .verify(Verify::cmd("sha256sum").arg(format!("/proc/{}/exe", p.pid))),
                col,
            );
            }
        }
        if deleted_seen {
            // already reported for this process: this socket is one more thing it is about, and why the
            // program is gone is not worked out again
            self.once(
                reported,
                "NET-DELETED-SOCKET",
                Finding::new(Severity::Critical, MODULE, "NET-DELETED-SOCKET", ""),
                col,
            );
        } else if p.exe_deleted() {
            let exe = p.exe_path().unwrap_or("?");
            // a package explains it only when it replaced the file or the log shows its removal
            let pkg_dir = correlate::package_explains_deletion(ctx, p);
            // an application that updates itself puts the next version next to the running one and
            // removes the old one (found by the lab's false-alarm test)
            let updated = !pkg_dir && correlate::updated_away(ctx, exe);
            let sev =
                if (pkg_dir || updated) && !exe.starts_with("/memfd:") { Severity::Medium } else { Severity::Critical };
            self.once(
                reported,
            "NET-DELETED-SOCKET",
            Finding::new(sev, MODULE, "NET-DELETED-SOCKET", format!("Process with a deleted binary holds a network socket: {}", p.display_name()))
                .pid(p.pid)
.evidence(proc_evidence(p, s))
                .description(if updated {
                    "The binary is gone from disk while the process runs, and a newer version of it lies beside the folder it was in: an application that updated itself. Restart it; if you do not know it, look closer."
                } else if pkg_dir {
                    "The binary is gone from disk while the process runs. After a package upgrade that is normal (restart the service); otherwise it may be malware that removed itself."
                } else {
                    "The binary is gone from disk while the process runs and holds a network socket – typical of malware that removes itself after starting."
                })
                .verify_all(proc_verify(p))
                .verify(Verify::cmd("cp").arg(format!("/proc/{}/exe", p.pid)).arg(format!("/root/pid{}-exe.bin", p.pid)).comment("keep a copy for analysis")),
            col,
        );
        }
    }
}

/// What [`check_socket_owner`] judges a socket and its process by.
fn socket_owner<'a>(
    ctx: &'a ScanCtx,
    s: &'a SocketEntry,
    p: &'a ProcInfo,
    reported: &mut HashSet<(String, u32)>,
    of_no_package: &'a BTreeSet<String>,
    namespace: Option<&'a str>,
) -> SocketOwner<'a> {
    let names = p.candidate_names();
    SocketOwner {
        ctx,
        s,
        p,
        of_no_package,
        is_shell: names.iter().any(|n| ctx.cfg.is_shell(n)),
        is_interp: names.iter().any(|n| ctx.cfg.is_interpreter(n)),
        on_stdio: p.socket_fds.iter().any(|(fd, ino)| *fd <= 2 && *ino == s.inode),
        remote_loop: ip_is_loopback(&s.remote.ip()),
        first_owner_of_listener: s.is_listening() && reported.insert((format!("LISTEN:{}", s.inode), 0)),
        namespace,
        names,
        about: std::cell::OnceCell::new(),
    }
}

/// A socket of another network namespace (see [`namespaces`]): only the shell rules, since a
/// container's or a service's own servers and clients are not this computer's network.
fn check_socket_owner_elsewhere(
    ctx: &ScanCtx,
    s: &SocketEntry,
    space: &str,
    p: &ProcInfo,
    col: &mut Collector,
    reported: &mut HashSet<(String, u32)>,
    of_no_package: &BTreeSet<String>,
) {
    let owner = socket_owner(ctx, s, p, reported, of_no_package, Some(space));
    if s.is_established() && (owner.is_shell || (owner.is_interp && owner.on_stdio)) {
        owner.reverse_shell(reported, col);
    } else if s.is_listening() && owner.is_shell {
        owner.bind_shell(reported, col);
    }
}

fn check_socket_owner(
    ctx: &ScanCtx,
    s: &SocketEntry,
    p: &ProcInfo,
    col: &mut Collector,
    reported: &mut HashSet<(String, u32)>,
    of_no_package: &BTreeSet<String>,
) {
    let owner = socket_owner(ctx, s, p, reported, of_no_package, None);
    // asked before `once` borrows the set: has this process's deleted program been reported already?
    let deleted_seen = p.exe_deleted() && reported.contains(&("NET-DELETED-SOCKET".to_string(), p.pid));
    owner.established(reported, col);
    owner.listening(reported, col);
    owner.odd_place(reported, col, deleted_seen);
}

/// The level the general judgement gives a listening port that is not expected (see
/// `NET-LISTEN-UNKNOWN` and `NET-BINDSHELL` in [`check_socket_owner`]) for this program, or `Info` when it would not
/// report it. The command line of a program is whatever the program says it is, so a finding made
/// from it (an AI server, a debugger ...) is raised to this level, never lowered below it.
fn unknown_listener_floor(
    ctx: &ScanCtx,
    p: &ProcInfo,
    s: &SocketEntry,
    of_no_package: &BTreeSet<String>,
    is_shell: bool,
    is_interp: bool,
) -> Severity {
    let cfg = ctx.cfg;
    // a shell or interpreter that waits for connections is judged as a bind shell is, whatever
    // else its command line says it is: a script interpreter run by root and open to the network
    // is at least High
    if is_shell {
        return Severity::Critical;
    }
    if is_interp {
        return if ip_is_loopback(&s.local.ip()) {
            Severity::Low
        } else if p.uid == 0 {
            Severity::High
        } else {
            Severity::Medium
        };
    }
    if cfg.is_listen_process_allowed(&p.display_name(), p.exe_path()) && !poses(p, of_no_package) {
        return Severity::Info;
    }
    let reachable = !ip_is_loopback(&s.local.ip()) && !ip_is_link_local(&s.local.ip());
    let user_app = p.uid != 0
        && !poses(p, of_no_package)
        && p.exe_path().is_some_and(|e| ["/usr/", "/opt/", "/app/", "/snap/"].iter().any(|d| e.starts_with(d)));
    let from_home = p.exe_path().is_some_and(|e| ["/home/", "/root/"].iter().any(|d| e.starts_with(d)));
    let root_unpackaged =
        p.uid == 0 && reachable && p.claimed().is_none() && p.exe_path().is_some_and(|e| of_no_package.contains(e));
    if user_app {
        Severity::Low
    } else if root_unpackaged || from_home && reachable {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Does a package own the program that runs (dpkg, or the Flatpak and Snap folders)? Programs in
/// a home folder, in /opt that no package lists, or in /tmp never do.
fn packaged_program(p: &ProcInfo, of_no_package: &BTreeSet<String>) -> bool {
    p.exe_path().is_some_and(|e| {
        (correlate::among_packaged_programs(e)
            || crate::exceptions::comes_from(e, &[crate::exceptions::Origin::Flatpak, crate::exceptions::Origin::Snap]))
            && !of_no_package.contains(e)
    })
}

/// Is the program among the packages' programs without belonging to any package?
fn poses(p: &ProcInfo, of_no_package: &BTreeSet<String>) -> bool {
    p.claimed().is_none()
        && p.exe_path().is_some_and(|e| correlate::among_packaged_programs(e) && of_no_package.contains(e))
}

/// Services that belong on 127.0.0.1: (what it is, how serious exposing it is).
pub fn local_only_service(names: &[String], cmdline: &str, port: u16) -> Option<(&'static str, Severity)> {
    let named = |list: &[&str]| names.iter().any(|n| list.contains(&n.as_str()));
    let line = cmdline.to_ascii_lowercase();
    let says = |list: &[&str]| list.iter().any(|w| line.contains(w));
    let word = |w: &str| line.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == w);
    let node = named(&["node", "nodejs"]);
    // a debugger runs whatever it is sent
    let debugger = says(&["--remote-debugging-port", "--inspect", "debugpy"]);
    let open_debugger =
        says(&["--remote-debugging-address=0.0.0.0", "--inspect=0.0.0.0", "--inspect-brk=0.0.0.0", "debugpy"]);
    if debugger && (open_debugger || port == 9222 || port == 9229) || node && port == 9229 {
        return Some(("A debugger", Severity::High));
    }
    if named(&[
        "redis-server",
        "valkey-server",
        "mongod",
        "memcached",
        "mysqld",
        "mariadbd",
        "postgres",
        "influxd",
        "couchdb",
        "etcd",
    ]) || says(&["org.elasticsearch"])
    {
        return Some(("A database", Severity::Medium));
    }
    if named(&["ollama", "llama-server", "lm-studio", "lmstudio", "koboldcpp", "localai"])
        || says(&["comfyui", "text-generation-webui", "open-webui", "gradio", "vllm", "lmstudio"])
    {
        return Some(("An AI model service", Severity::Medium));
    }
    if word("mcp") || says(&["mcp-server", "modelcontextprotocol"]) {
        return Some(("An AI agent tool server", Severity::Medium));
    }
    if says(&[
        "jupyter",
        "/vite",
        "webpack-dev-server",
        "webpack serve",
        "next dev",
        "ng serve",
        "flask run",
        "manage.py runserver",
        "http.server",
        "php -s ",
        "live-server",
    ]) {
        return Some(("A development server", Severity::Medium));
    }
    if named(&["syncthing"]) && port == 8384
        || named(&["transmission-daemon", "transmission-qt", "transmission-gtk"]) && port == 9091
        || named(&["qbittorrent", "qbittorrent-nox"]) && port == 8080
    {
        return Some(("A program's control page", Severity::Medium));
    }
    None
}

/// What the listeners whose owner turns up late are judged with, as the others were.
struct Judged<'a> {
    reported: &'a mut HashSet<(String, u32)>,
    of_no_package: &'a BTreeSet<String>,
    cmdlines: &'a mut sockets::Cmdlines,
}

/// A listener of the scan's own reading without an owner, as it is looked at again: by its protocol,
/// address and port.
fn listener_key(s: &SocketEntry) -> (&'static str, IpAddr, u16) {
    (s.proto.name(), s.local.ip(), s.local.port())
}

/// The listeners without an owner: on the running system confirmed first ([`orphans`]), then
/// reported, or judged with the owner that turned up; on another root reported at once, as before.
fn judge_orphans(
    ctx: &ScanCtx,
    col: &mut Collector,
    found: &[(usize, &SocketEntry)],
    connections: &mut [Connection],
    judged: &mut Judged,
) {
    if found.is_empty() {
        return;
    }
    if !ctx.sys.is_live() {
        for (_, s) in found {
            check_orphan(ctx, s, col);
        }
        return;
    }
    let keys: Vec<_> = found.iter().map(|(_, s)| listener_key(s)).collect::<BTreeSet<_>>().into_iter().collect();
    let confirmed = orphans::confirm(keys, orphans::PAUSE, || {
        let sockets = hidden::sockets_now(ctx).ok()?;
        let owners = crate::procinfo::socket_owners(ctx.sys)?;
        Some(orphans::by_identity(
            sockets.iter().filter(|s| s.is_listening()).map(|s| (listener_key(s), owners.get(&s.inode).copied())),
        ))
    });
    for (at, s) in found {
        let key = listener_key(s);
        if confirmed.unowned.contains(&key) {
            check_orphan(ctx, s, col);
        } else if let Some((_, pid)) = confirmed.owned.iter().find(|(k, _)| *k == key) {
            let Some(p) = ctx
                .processes
                .iter()
                .find(|p| p.pid == *pid)
                .cloned()
                .or_else(|| crate::procinfo::read_proc(ctx.sys, *pid))
            else {
                continue;
            };
            let c = &mut connections[*at];
            (c.pid, c.process, c.cmdline, c.exe) =
                (Some(p.pid), Some(p.display_name()), Some(judged.cmdlines.of(&p)), p.exe.clone());
            check_socket_owner(ctx, s, &p, col, judged.reported, judged.of_no_package);
        }
    }
    if confirmed.gone > 0 {
        col.note(format!(
            "{} listening socket(s) had no owner process only for a moment (opened or closed while the scan read the processes) \u{2013} not reported",
            confirmed.gone
        ));
    }
}

/// A connection of the scan's own reading without an owner, as it is looked at again: by its
/// protocol and its two addresses.
fn connection_key(s: &SocketEntry) -> (&'static str, std::net::SocketAddr, std::net::SocketAddr) {
    (s.proto.name(), s.local, s.remote)
}

/// The ports of the servers that the kernel's own clients talk to when such a file system is
/// mounted: NFS (2049, and the port mapper, 111) and CIFS/SMB (445, 139). Their connections have
/// no process.
fn kernel_client_ports(ctx: &ScanCtx) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for m in crate::mounttable::read(ctx.sys) {
        if m.kind.starts_with("nfs") {
            ports.extend([2049, 111]);
        } else if ["cifs", "smb3", "smbfs"].contains(&m.kind.as_str()) {
            ports.extend([445, 139]);
        }
    }
    ports
}

/// Is this socket one [`check_orphan_connection`] would judge: an established TCP connection with
/// an inode (the kernel's own sockets have none) to an address of the internet, seen as root
/// (without root most processes' sockets cannot be seen, so a missing owner says nothing), and
/// not to a server of a file system the kernel has mounted? Closing connections (FIN_WAIT,
/// TIME_WAIT, CLOSE_WAIT …) are not established. WireGuard is UDP.
fn outgoing_candidate(ctx: &ScanCtx, s: &SocketEntry, kernel_clients: &BTreeSet<u16>) -> bool {
    ctx.privileged
        && s.proto.is_tcp()
        && s.is_established()
        && s.inode != 0
        && super::netwatch::is_public(&s.remote.ip())
        && !kernel_clients.contains(&s.remote.port())
}

/// The connections without an owner: on the running system confirmed first ([`orphans`]), then
/// reported, or judged with the owner that turned up; on another root reported at once.
fn judge_outgoing(
    ctx: &ScanCtx,
    col: &mut Collector,
    found: &[(usize, &SocketEntry)],
    connections: &mut [Connection],
    judged: &mut Judged,
) {
    if found.is_empty() {
        return;
    }
    if !ctx.sys.is_live() {
        for (_, s) in found {
            check_orphan_connection(s, col);
        }
        return;
    }
    let keys: Vec<_> = found.iter().map(|(_, s)| connection_key(s)).collect::<BTreeSet<_>>().into_iter().collect();
    let confirmed = orphans::confirm(keys, orphans::PAUSE, || {
        let sockets = hidden::sockets_now(ctx).ok()?;
        let owners = crate::procinfo::socket_owners(ctx.sys)?;
        Some(orphans::by_identity(
            sockets.iter().filter(|s| s.is_established()).map(|s| (connection_key(s), owners.get(&s.inode).copied())),
        ))
    });
    for (at, s) in found {
        let key = connection_key(s);
        if confirmed.unowned.contains(&key) {
            check_orphan_connection(s, col);
        } else if let Some((_, pid)) = confirmed.owned.iter().find(|(k, _)| *k == key) {
            let Some(p) = ctx
                .processes
                .iter()
                .find(|p| p.pid == *pid)
                .cloned()
                .or_else(|| crate::procinfo::read_proc(ctx.sys, *pid))
            else {
                continue;
            };
            let c = &mut connections[*at];
            (c.pid, c.process, c.cmdline, c.exe) =
                (Some(p.pid), Some(p.display_name()), Some(judged.cmdlines.of(&p)), p.exe.clone());
            check_socket_owner(ctx, s, &p, col, judged.reported, judged.of_no_package);
        }
    }
    if confirmed.gone > 0 {
        col.note(format!(
            "{} connection(s) to the internet had no owner process only for a moment (opened or closed while the scan read the processes) \u{2013} not reported",
            confirmed.gone
        ));
    }
}

fn check_orphan_connection(s: &SocketEntry, col: &mut Collector) {
    col.push(
        Finding::new(
            Severity::High,
            MODULE,
            "NET-ORPHAN-CONN",
            format!("Connection to the internet without a visible owner process: {}", s.remote),
        )
        .facts(crate::finding::Facts { port: Some(format!("tcp/{}", s.remote.port())), ..Default::default() })
        .about([format!("uid {}: a connection to {} without an owner process {}", s.uid, s.remote, crate::finding::UNKNOWN)])
        .evidence(format!("{} uid {} inode {}", sock_desc(s), s.uid, s.inode))
        .description("No visible process holds this established connection to an address of the internet, although the scan runs as root and can see every process's open files. A process hidden by a rootkit looks like this: it talks to its owner while no process list shows it. The kernel's own file system clients (NFS, CIFS) are left out.")
        .verify(Verify::cmd("ss -tnpe").pipe(Verify::cmd("grep").arg(s.remote.to_string())))
        .verify(Verify::cmd("find /proc/[0-9]*/fd -lname").arg(format!("socket:\\[{}\\]", s.inode)).fixed("2>/dev/null")),
    );
}

/// Is this socket one [`check_orphan`] would judge: a listener with an inode, seen as root, on a
/// port no setting allows? The built-in ports of applications hold only for packaged programs, and
/// a listener without an owner is no packaged program: a hidden process on tcp/22 is reported. A
/// port the person added holds for it, as before (the kernel's NFS server has no process).
fn orphan_candidate(ctx: &ScanCtx, s: &SocketEntry) -> bool {
    s.is_listening()
        && s.inode != 0
        && ctx.privileged
        && !ctx.cfg.is_listen_allowed_for(s.proto.family(), s.local.port(), false)
}

fn check_orphan(ctx: &ScanCtx, s: &SocketEntry, col: &mut Collector) {
    if !orphan_candidate(ctx, s) {
        return;
    }
    // kernel NFS services (the NFSv4.0 callback, lockd) listen without a process; if their kernel
    // threads and an NFS mount exist, that is the likely explanation
    let nfs_thread = ctx
        .processes
        .iter()
        .find(|p| p.is_kernel_thread() && (p.comm.starts_with("NFSv4 callback") || p.comm == "lockd"))
        .map(|p| p.comm.clone());
    let nfs_mount = crate::mounttable::read(ctx.sys)
        .into_iter()
        .find(|m| m.kind.starts_with("nfs"))
        .map(|m| format!("{} {} {}", m.source, m.point, m.kind));
    let (sev, desc) = match (&nfs_thread, &nfs_mount, s.uid) {
        (Some(t), Some(_), 0) => (
            Severity::Low,
            format!("No process has the socket open, but the kernel thread [{t}] and an NFS mount exist. It is almost certainly the kernel NFS client (lockd for file locking, or the NFSv4.0 callback channel, which listen on random ports). Fixed ports can be set in /etc/modprobe.d (options lockd nlm_udpport=… nlm_tcpport=…, options nfs callback_tcpport=…)."),
        ),
        _ => (
            if s.proto.is_tcp() { Severity::High } else { Severity::Low },
            "No visible process has the socket open. Kernel services (NFS, WireGuard, VXLAN) can cause this, but it can also be a process hidden by a rootkit.".to_string(),
        ),
    };
    col.push(
        Finding::new(
            sev,
            MODULE,
            "NET-ORPHAN-LISTEN",
            format!("Listening socket without a visible owner process: {}/{}", s.proto.family(), s.local.port()),
        )
        .facts(crate::finding::Facts {
            port: Some(format!("{}/{}", s.proto.family(), s.local.port())),
            kernel_thread: nfs_thread.is_some() && nfs_mount.is_some(),
            ..Default::default()
        })
        .about([format!(
            "uid {}: {} port {} without an owner process, reachable from {} {}",
            s.uid,
            s.proto.family(),
            s.local.port(),
            exposure(&s.local.ip()),
            crate::finding::UNKNOWN
        )])
        .evidence(format!(
            "{} uid {} inode {}{}",
            sock_desc(s),
            s.uid,
            s.inode,
            match (&nfs_thread, &nfs_mount) {
                (Some(t), Some(m)) => format!("\nkernel thread [{t}], mount: {m}"),
                _ => String::new(),
            }
        ))
        .description(desc)
        .verify("cat /sys/module/nfs/parameters/callback_tcpport; grep nfs /proc/mounts; rpcinfo -p")
        .verify(Verify::cmd("ss -tulpne").pipe(Verify::cmd("grep").arg(format!(":{} ", s.local.port()))))
        .verify(
            Verify::cmd("find /proc/[0-9]*/fd -lname").arg(format!("socket:\\[{}\\]", s.inode)).fixed("2>/dev/null"),
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without root most processes' open files cannot be read, so a connection without an owner says
    /// nothing: only a scan as root reports one.
    #[test]
    fn a_connection_without_an_owner_counts_only_as_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys = crate::sys::SysRoot::new(dir.path());
        let cfg = crate::config::Config::default();
        let line =
            "   0: 0F02000A:9C40 FAB6EDB9:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 9100 2 0 0\n";
        let (sockets, _) = sockets::parse_proc_net(&format!("header\n{line}"), sockets::Proto::Tcp);
        let s = &sockets[0];
        for (privileged, counts) in [(true, true), (false, false)] {
            let ctx = ScanCtx {
                sys: &sys,
                cfg: &cfg,
                deep_pid_scan: false,
                wallet_watch_secs: 0,
                privileged,
                processes: &[],
                accounts: Vec::new(),
            };
            assert_eq!(outgoing_candidate(&ctx, s, &BTreeSet::new()), counts, "privileged {privileged}");
            assert!(!outgoing_candidate(&ctx, s, &BTreeSet::from([443])), "a kernel client's server port");
        }
    }
}
