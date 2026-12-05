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

pub const MODULE: &str = "net_proc";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Proto {
    pub const ALL: [Proto; 4] = [Proto::Tcp, Proto::Tcp6, Proto::Udp, Proto::Udp6];

    pub fn proc_file(&self) -> &'static str {
        match self {
            Proto::Tcp => "/proc/net/tcp",
            Proto::Tcp6 => "/proc/net/tcp6",
            Proto::Udp => "/proc/net/udp",
            Proto::Udp6 => "/proc/net/udp6",
        }
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Proto::Tcp6 | Proto::Udp6)
    }

    pub fn is_tcp(&self) -> bool {
        matches!(self, Proto::Tcp | Proto::Tcp6)
    }

    /// "tcp" or "udp" (for the whitelist, independent of the IP version).
    pub fn family(&self) -> &'static str {
        if self.is_tcp() {
            "tcp"
        } else {
            "udp"
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Tcp6 => "tcp6",
            Proto::Udp => "udp",
            Proto::Udp6 => "udp6",
        }
    }
}

/// TCP state names, as in include/net/tcp_states.h.
pub fn tcp_state_name(code: u8) -> &'static str {
    match code {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        0x0C => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

/// One line from /proc/net/*.
#[derive(Debug, Clone, PartialEq)]
pub struct SocketEntry {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

impl SocketEntry {
    /// TCP in LISTEN, or unconnected UDP (state 07 with remote address 0).
    pub fn is_listening(&self) -> bool {
        if self.proto.is_tcp() {
            self.state == 0x0A
        } else {
            self.state == 0x07 && self.remote.port() == 0
        }
    }

    pub fn is_established(&self) -> bool {
        self.state == 0x01
    }

    pub fn state_name(&self) -> &'static str {
        if self.proto.is_tcp() {
            tcp_state_name(self.state)
        } else if self.is_listening() {
            "UNCONN"
        } else if self.state == 0x01 {
            "ESTABLISHED"
        } else {
            "UNCONN"
        }
    }
}

/// Parse "0100007F:0035" (IPv4) or 32 hex characters plus a port (IPv6).
///
/// The kernel prints the address as 32-bit words in host byte order, so each word is converted with
/// `to_ne_bytes`. The port is a plain number.
pub fn parse_hex_addr(s: &str, v6: bool) -> Result<SocketAddr> {
    let (ip_hex, port_hex) =
        s.split_once(':').ok_or_else(|| ScanError::parse("/proc/net", format!("no ':' in address '{s}'")))?;
    let port = u16::from_str_radix(port_hex, 16)
        .map_err(|e| ScanError::parse("/proc/net", format!("invalid port '{port_hex}': {e}")))?;
    let word = |chunk: &str| {
        u32::from_str_radix(chunk, 16)
            .map_err(|e| ScanError::parse("/proc/net", format!("invalid address '{chunk}': {e}")))
    };
    let ip = if v6 {
        if ip_hex.len() != 32 || !ip_hex.is_ascii() {
            return Err(ScanError::parse("/proc/net", format!("wrong length of IPv6 address '{ip_hex}'")));
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let w = word(&ip_hex[i * 8..i * 8 + 8])?;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if ip_hex.len() != 8 {
            return Err(ScanError::parse("/proc/net", format!("wrong length of IPv4 address '{ip_hex}'")));
        }
        IpAddr::V4(Ipv4Addr::from(word(ip_hex)?.to_ne_bytes()))
    };
    Ok(SocketAddr::new(ip, port))
}

/// The reverse of [`parse_hex_addr`], used to build test data.
pub fn encode_hex_addr(addr: &SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{:08X}:{:04X}", u32::from_ne_bytes(v4.octets()), addr.port()),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut s = String::new();
            for i in 0..4 {
                let w = u32::from_ne_bytes([o[i * 4], o[i * 4 + 1], o[i * 4 + 2], o[i * 4 + 3]]);
                s.push_str(&format!("{w:08X}"));
            }
            format!("{s}:{:04X}", addr.port())
        }
    }
}

/// Parse the contents of a /proc/net file. Malformed lines are skipped and counted.
pub fn parse_proc_net(content: &str, proto: Proto) -> (Vec<SocketEntry>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in content.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        match parse_line(line, proto) {
            Some(e) => out.push(e),
            None => bad += 1,
        }
    }
    (out, bad)
}

fn parse_line(line: &str, proto: Proto) -> Option<SocketEntry> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    Some(SocketEntry {
        proto,
        local: parse_hex_addr(f[1], proto.is_v6()).ok()?,
        remote: parse_hex_addr(f[2], proto.is_v6()).ok()?,
        state: u8::from_str_radix(f[3], 16).ok()?,
        uid: f[7].parse().ok()?,
        inode: f[9].parse().ok()?,
    })
}

pub fn ip_is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().map(|m| m.is_loopback()).unwrap_or(false),
    }
}

/// Who can reach a listening socket.
pub fn exposure(address: &IpAddr) -> &'static str {
    if address.is_unspecified() {
        "every network this computer is on"
    } else if ip_is_loopback(address) {
        "only this computer"
    } else if crate::modules::netwatch::is_public(address) {
        "the internet, through that address"
    } else {
        "the network of that address"
    }
}

fn note_exposure(col: &mut Collector) {
    let mut ports: [BTreeSet<(String, u16)>; 3] = Default::default();
    for c in col.inventory.connections.iter().filter(|c| c.listening) {
        let Ok(ip) = c.local_addr.parse::<IpAddr>() else { continue };
        let group = if ip.is_unspecified() {
            0
        } else if ip_is_loopback(&ip) {
            2
        } else {
            1
        };
        ports[group].insert((c.proto.chars().take(3).collect(), c.local_port));
    }
    let [all, some, local] = ports.map(|p| p.len());
    if all + some + local > 0 {
        col.note(format!(
            "Listening ports: {all} open to every network, {some} on a single address, {local} only for this computer"
        ));
    }
}

pub(crate) fn ip_is_link_local(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

/// A connection mapped to its process (shown in the window and in JSON).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Connection {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub listening: bool,
    pub uid: u32,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub cmdline: Option<String>,
    pub exe: Option<String>,
}

/// Read all four /proc/net files.
pub fn read_sockets(ctx: &ScanCtx, col: &mut Collector) -> Vec<SocketEntry> {
    let mut all = Vec::new();
    for proto in Proto::ALL {
        match ctx.sys.read_string_max(proto.proc_file(), LARGE_READ) {
            Ok(text) => {
                let (entries, bad) = parse_proc_net(&text, proto);
                if bad > 0 {
                    col.note(format!("{}: {bad} lines could not be parsed", proto.proc_file()));
                }
                all.extend(entries);
            }
            Err(e) if e.is_not_found() => col.note(format!("{} does not exist (IPv6 disabled?)", proto.proc_file())),
            Err(e) => col.note(e.to_string()),
        }
    }
    all
}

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
        col.note(format!(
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

    for s in &sockets {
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
            cmdline: first.map(|p| p.cmdline_str()),
            exe: first.and_then(|p| p.exe.clone()),
        });

        if pids.is_empty() {
            check_orphan(ctx, s, col);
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
    col.inventory.connections = connections;
    show_all_sockets(&mut col.findings[first_finding..], &sockets, &by_pid);
    super::net_group::group_listener_findings(col, first_finding);
    super::netwatch::run(ctx, col, &of_no_package);
    super::tunnels::run(ctx, col);
    super::netlocal::run(ctx, col);
    note_exposure(col);
    check_ps_view(ctx, col);

    check_ss_consistency(ctx, col);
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
        let Some(p) =
            f.evidence.strip_prefix("PID ").and_then(|rest| by_pid.get(&rest.split(' ').next()?.parse().ok()?))
        else {
            continue;
        };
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

fn check_socket_owner(
    ctx: &ScanCtx,
    s: &SocketEntry,
    p: &ProcInfo,
    col: &mut Collector,
    reported: &mut HashSet<(String, u32)>,
    of_no_package: &BTreeSet<String>,
) {
    let cfg = ctx.cfg;
    let names = p.candidate_names();
    let is_shell = names.iter().any(|n| cfg.is_shell(n));
    let is_interp = names.iter().any(|n| cfg.is_interpreter(n));
    let on_stdio = p.socket_fds.iter().any(|(fd, ino)| *fd <= 2 && *ino == s.inode);
    let remote_loop = ip_is_loopback(&s.remote.ip());
    // a listening socket is reported once, even if several processes share it
    let first_owner_of_listener = s.is_listening() && reported.insert((format!("LISTEN:{}", s.inode), 0));
    // what this socket is: where it connects, or the port it listens on and who can reach it
    // (computed only when a finding needs it, since it may read a script)
    let about = std::cell::LazyCell::new(|| {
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
        format!("{} {end}", p.subject(ctx))
    });
    // one finding per process and rule; every further socket becomes another subject
    let mut once = |rule: &str, f: Finding, col: &mut Collector| {
        if reported.insert((rule.to_string(), p.pid)) {
            col.push(f.about([about.as_str()]));
        } else {
            let process = format!("PID {} ", p.pid);
            if let Some(earlier) =
                col.findings.iter_mut().rev().find(|f| f.rule == rule && f.evidence.starts_with(&process))
            {
                earlier.add_subjects([about.as_str()]);
            }
        }
    };

    if s.is_established() {
        if is_shell || (is_interp && on_stdio) {
            let sev = if remote_loop && !on_stdio { Severity::High } else { Severity::Critical };
            once(
                "NET-REVSHELL",
                Finding::new(sev, MODULE, "NET-REVSHELL", format!("Possible reverse shell: {} has an open network connection", p.display_name()))
                    .evidence(format!(
                        "{}{}",
                        proc_evidence(p, s),
                        if on_stdio { "\nstandard input/output (fd 0-2) is connected directly to the socket" } else { "" }
                    ))
                    .description("A shell or network tool (bash, sh, nc, socat …) with an established connection is the classic sign of a reverse shell. If fd 0–2 point to a socket, the shell is controlled over the network.")
                    .verify_all(proc_verify(p)),
                col,
            );
        } else if is_interp && !remote_loop {
            let sev = if p.uid == 0 { Severity::Medium } else { Severity::Low };
            once(
                "NET-INTERP-CONN",
                Finding::new(sev, MODULE, "NET-INTERP-CONN", format!("Script interpreter with an outgoing connection: {}", p.display_name()))
                    .evidence(proc_evidence(p, s))
                    .description("A script interpreter (python, perl, ruby …) is talking to a remote computer. Often legitimate (updates, services), but check the script and the receiver.")
                    .verify_all(proc_verify(p)),
                col,
            );
        }
        if cfg.suspicious_remote_ports.contains(&s.remote.port()) {
            once(
                "NET-SUSP-PORT",
                Finding::new(
                    Severity::High,
                    MODULE,
                    "NET-SUSP-PORT",
                    format!("Connection to a typical backdoor port {}", s.remote.port()),
                )
                .evidence(proc_evidence(p, s))
                .description(
                    "The port is often used by reverse shells, IRC botnets or backdoors (4444, 1337, 31337 …).",
                )
                .verify_all(proc_verify(p)),
                col,
            );
        }
    }

    // a database, debugger, AI or development server reachable from the whole network
    let exposed = s.is_listening()
        && !ip_is_loopback(&s.local.ip())
        && !ip_is_link_local(&s.local.ip())
        && !cfg.is_listen_allowed(s.proto.family(), s.local.port())
        && !is_shell;
    let service = exposed.then(|| local_only_service(&names, &p.cmdline_str(), s.local.port())).flatten();
    if let Some((what, severity)) = service {
        // once per port, also when it listens on both IPv4 and IPv6
        once(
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
                        .evidence(format!("{}\nreachable from only this computer", proc_evidence(p, s)))
                        .about([about.as_str()])
                        .description("A script serves something on this computer only. Development tools and local apps do this; web pages in your browser can talk to it, so know what it is.")
                        .verify_all(proc_verify(p)),
                );
            }
        } else if is_shell || is_interp {
            let sev = if is_shell {
                Severity::Critical
            } else if p.uid == 0 {
                Severity::High
            } else {
                Severity::Medium
            };
            once(
                "NET-BINDSHELL",
                Finding::new(sev, MODULE, "NET-BINDSHELL", format!("Possible bind shell: {} listens on port {}", p.display_name(), s.local.port()))
                    .evidence(proc_evidence(p, s))
                    .description("A shell, nc/socat or a script interpreter that listens on a port can receive commands from outside (bind shell).")
                    .verify_all(proc_verify(p)),
                col,
            );
        } else if first_owner_of_listener
            && !cfg.is_listen_allowed(s.proto.family(), s.local.port())
            // a trusted name means nothing for a program of no package placed among the system's programs
            && !(cfg.is_listen_process_allowed(&p.display_name(), p.exe_path()) && !poses(p, of_no_package))
            && !(p.is_program(&["dnsmasq"]) && p.exe_path().map(|e| e.starts_with("/usr/")).unwrap_or(false) && p.cmdline_str().contains("--conf-file=/var/lib/libvirt/dnsmasq/"))
            // only this machine (loopback) or only the directly attached link (fe80::)
            && (cfg.report_loopback_listeners || !(ip_is_loopback(&s.local.ip()) || ip_is_link_local(&s.local.ip())))
        {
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
            let root_unpackaged = p.uid == 0
                && reachable
                && p.claimed().is_none()
                && p.exe_path().is_some_and(|e| of_no_package.contains(e));
            let severity = if steam || user_app {
                Severity::Low
            } else if root_unpackaged || from_home && reachable {
                Severity::High
            } else {
                Severity::Medium
            };
            col.push(
                Finding::new(severity, MODULE, "NET-LISTEN-UNKNOWN", format!("Unknown listening port {}/{} ({})", s.proto.family(), s.local.port(), p.display_name()))
                    .evidence(format!("{}\nreachable from {}", proc_evidence(p, s), exposure(&s.local.ip())))
                    .about([about.as_str()])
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
    }

    // processes that hold sockets and run from unusual places
    if let Some(exe) = p.exe_path() {
        if cfg.is_temp_path(exe) && !super::common::is_appimage_mount(ctx.sys, exe) {
            once(
                "NET-TMP-SOCKET",
                Finding::new(Severity::Critical, MODULE, "NET-TMP-SOCKET", format!("Process from a temporary directory holds a network socket: {exe}"))
                    .evidence(proc_evidence(p, s))
                    .description("Binaries in /tmp, /var/tmp, /dev/shm or /run do not belong in a service. It is a common pattern for downloaded malware.")
                    .verify_all(proc_verify(p))
                    .verify(Verify::cmd("sha256sum").arg(format!("/proc/{}/exe", p.pid))),
                col,
            );
        }
    }
    if p.exe_deleted() {
        let exe = p.exe_path().unwrap_or("?");
        let pkg_dir = ["/usr/", "/opt/", "/lib/"].iter().any(|d| exe.starts_with(d));
        // an application that updates itself puts the next version next to the running one and
        // removes the old one (found by the lab's false-alarm test)
        let updated = !pkg_dir && correlate::updated_away(ctx, exe);
        let sev =
            if (pkg_dir || updated) && !exe.starts_with("/memfd:") { Severity::Medium } else { Severity::Critical };
        once(
            "NET-DELETED-SOCKET",
            Finding::new(sev, MODULE, "NET-DELETED-SOCKET", format!("Process with a deleted binary holds a network socket: {}", p.display_name()))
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

fn check_orphan(ctx: &ScanCtx, s: &SocketEntry, col: &mut Collector) {
    if !s.is_listening() || s.inode == 0 || !ctx.privileged {
        return;
    }
    if ctx.cfg.is_listen_allowed(s.proto.family(), s.local.port()) {
        return;
    }
    // kernel NFS services (the NFSv4.0 callback, lockd) listen without a process; if their kernel
    // threads and an NFS mount exist, that is the likely explanation
    let nfs_thread = ctx
        .processes
        .iter()
        .find(|p| p.is_kernel_thread() && (p.comm.starts_with("NFSv4 callback") || p.comm == "lockd"))
        .map(|p| p.comm.clone());
    let nfs_mount = ctx.sys.read_string("/proc/mounts").ok().and_then(|m| {
        m.lines()
            .find(|l| l.split_whitespace().nth(2).map(|t| t.starts_with("nfs")).unwrap_or(false))
            .map(|l| l.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
    });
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

/// Parse `ss -H -l -n -t -u` into (protocol, port).
pub fn parse_ss_listeners(out: &str) -> BTreeSet<(String, u16)> {
    let mut set = BTreeSet::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let proto = if f[0].starts_with("tcp") {
            "tcp"
        } else if f[0].starts_with("udp") {
            "udp"
        } else {
            continue;
        };
        if let Some(port) = f[4].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            set.insert((proto.to_string(), port));
        }
    }
    set
}

/// Ports that `ss` lists but /proc/net does not. For TCP only listening lines count; for UDP any
/// line with that port does, so a socket that connected to a peer meanwhile is not "hidden".
pub fn missing_from_proc(ss: &BTreeSet<(String, u16)>, sockets: &[SocketEntry]) -> BTreeSet<(String, u16)> {
    let known: BTreeSet<(String, u16)> = sockets
        .iter()
        .filter(|s| !s.proto.is_tcp() || s.is_listening())
        .map(|s| (s.proto.family().to_string(), s.local.port()))
        .collect();
    ss.difference(&known).cloned().collect()
}

/// How many consecutive comparisons a port must be missing from /proc/net before it is reported.
const SS_LOOKS: usize = 3;

/// Compare up to [`SS_LOOKS`] times, `pause` apart. Each `look` returns the ports `ss` shows that
/// /proc/net lacks at that moment. Returns the ports missing every time, and how many others were
/// missing only some of the time (sockets opening and closing). `None` if a comparison failed.
pub fn stays_hidden(
    pause: Duration,
    mut look: impl FnMut() -> Option<BTreeSet<(String, u16)>>,
) -> Option<(BTreeSet<(String, u16)>, usize)> {
    let mut hidden = look()?;
    let first = hidden.len();
    for _ in 1..SS_LOOKS {
        if hidden.is_empty() {
            break;
        }
        std::thread::sleep(pause);
        let again = look()?;
        hidden.retain(|port| again.contains(port));
    }
    let passing = first - hidden.len();
    Some((hidden, passing))
}

/// The four /proc/net files as they are now.
fn sockets_now(ctx: &ScanCtx) -> Result<Vec<SocketEntry>> {
    let mut all = Vec::new();
    for proto in Proto::ALL {
        match ctx.sys.read_string_max(proto.proc_file(), LARGE_READ) {
            Ok(text) => all.extend(parse_proc_net(&text, proto).0),
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(all)
}

fn check_ss_consistency(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let ss = match crate::external_tools::find_binary("ss") {
        Some(p) => p,
        None => {
            col.note("ss is missing – the comparison between ss and /proc/net was skipped");
            return;
        }
    };
    let mut error = None;
    // /proc/net is read just before and just after ss, so both see the same moment
    let result = stays_hidden(Duration::from_secs(2), || {
        let look = || -> Result<BTreeSet<(String, u16)>> {
            let mut sockets = sockets_now(ctx)?;
            let out = crate::external_tools::run_capture(&ss, &["-H", "-l", "-n", "-t", "-u"], 20)?;
            // a partial list would not show what is hidden
            if out.status != Some(0) {
                return Err(ScanError::Tool { tool: "ss".into(), msg: out.reason() });
            }
            sockets.extend(sockets_now(ctx)?);
            Ok(missing_from_proc(&parse_ss_listeners(&out.stdout), &sockets))
        };
        look().map_err(|e| error = Some(e.to_string())).ok()
    });
    let Some((hidden, passing)) = result else {
        col.note(format!("The comparison between ss and /proc/net could not be made: {}", error.unwrap_or_default()));
        return;
    };
    if passing > 0 {
        col.note(format!(
            "{passing} port(s) differed between ss and /proc/net only for a moment (short-lived sockets) – not reported"
        ));
    }
    for (proto, port) in &hidden {
        col.push(
            Finding::new(Severity::High, MODULE, "NET-SS-MISMATCH", format!("Port {proto}/{port} is visible in ss but not in /proc/net"))
                .evidence(format!("ss (netlink) showed a listening {proto} socket on port {port} in {SS_LOOKS} comparisons in a row, each time missing from /proc/net/{proto}*"))
                .description("ss reads through netlink while /proc/net is read as a file. A rootkit that filters /proc can hide ports that are still visible through netlink. Sockets that only live for a moment are ruled out by comparing several times.")
                .verify(Verify::cmd("ss -tulpne").pipe(Verify::cmd("grep").arg(format!(":{port} "))))
                .verify(Verify::cmd("grep -i").arg(format!(":{port:04X} ")).arg(format!("/proc/net/{proto}")).arg(format!("/proc/net/{proto}6"))),
        );
    }
}

/// Process ids from /proc/sched_debug or /sys/kernel/debug/sched/debug.
///
/// The lines under "runnable tasks:" look like ` S   task-name   PID   tree-key  switches ...`, where
/// tree-key is a decimal number.
pub fn parse_sched_debug(content: &str) -> BTreeSet<u32> {
    let mut pids = BTreeSet::new();
    let mut in_tasks = false;
    for line in content.lines() {
        if line.starts_with("cpu#") {
            in_tasks = false;
            continue;
        }
        if line.contains("runnable tasks:") {
            in_tasks = true;
            continue;
        }
        if !in_tasks || line.trim().is_empty() || line.trim_start().starts_with('-') || line.contains("tree-key") {
            continue;
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        for i in 1..t.len().saturating_sub(1) {
            if let Ok(pid) = t[i].parse::<u32>() {
                if t[i + 1].contains('.') && t[i + 1].parse::<f64>().is_ok() {
                    pids.insert(pid);
                    break;
                }
            }
        }
    }
    pids
}

fn is_thread_of_other(ctx: &ScanCtx, pid: u32) -> Option<bool> {
    let st = ctx.sys.read_string(format!("/proc/{pid}/status")).ok()?;
    let tgid: u32 = crate::procinfo::status_field(&st, "Tgid")?.parse().ok()?;
    Some(tgid != pid)
}

fn check_hidden_processes(ctx: &ScanCtx, col: &mut Collector) {
    let visible: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let sched_sources = ["/proc/sched_debug", "/sys/kernel/debug/sched/debug"];
    let mut sched_pids: Option<BTreeSet<u32>> = None;
    let mut used = "";
    for src in sched_sources {
        if let Ok(text) = ctx.sys.read_string(src) {
            let p = parse_sched_debug(&text);
            if !p.is_empty() {
                sched_pids = Some(p);
                used = src;
                break;
            }
        }
    }

    let mut hidden: BTreeSet<u32> = BTreeSet::new();
    match &sched_pids {
        Some(sp) => {
            for pid in sp {
                if *pid == 0 || visible.contains(pid) {
                    continue;
                }
                match is_thread_of_other(ctx, *pid) {
                    Some(true) => continue, // thread – not in the listing but normal
                    _ => {
                        hidden.insert(*pid);
                    }
                }
            }
            // on a live system, confirm once more so short-lived processes do not raise an alarm
            if ctx.sys.is_live() && !hidden.is_empty() {
                let again: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
                let sched_again = ctx.sys.read_string(used).map(|t| parse_sched_debug(&t)).unwrap_or_default();
                hidden.retain(|p| !again.contains(p) && sched_again.contains(p));
            }
        }
        None => col.note("/proc/sched_debug and /sys/kernel/debug/sched/debug could not be read (needs root and debugfs) – the scheduler comparison was skipped"),
    }

    if ctx.deep_pid_scan {
        let max: u32 = ctx
            .sys
            .read_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(4_194_304)
            .min(4_194_304);
        for pid in 1..=max {
            if visible.contains(&pid) || hidden.contains(&pid) {
                continue;
            }
            if ctx.sys.exists(format!("/proc/{pid}/status")) && is_thread_of_other(ctx, pid) == Some(false) {
                let again = crate::procinfo::list_pids(ctx.sys);
                if !again.contains(&pid) {
                    hidden.insert(pid);
                }
            }
        }
    }

    for pid in hidden {
        let info = crate::procinfo::read_proc(ctx.sys, pid);
        let evidence = match &info {
            Some(p) => format!("PID {pid} can be read directly (/proc/{pid}/status) but is missing from the /proc directory\nexe={} cmdline=\"{}\"", p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300)),
            None => format!("PID {pid} is in the scheduler ({used}) but not in /proc"),
        };
        col.push(
            Finding::new(Severity::High, MODULE, "NET-HIDDEN-PID", format!("Dold process: PID {pid}"))
                .evidence(evidence)
                .about([info.as_ref().map_or_else(|| format!("a process that cannot be read {}", crate::finding::UNKNOWN), |p| p.subject(ctx))])
                .description("The process is visible to the kernel scheduler but not in the /proc listing. That is a typical sign of a rootkit filtering readdir() on /proc.")
                .verify(Verify::cmd("cat").arg(format!("/proc/{pid}/status")))
                .verify(Verify::cmd("ls -l").arg(format!("/proc/{pid}/exe")))
                .verify("ps -eLf | wc -l; ls -d /proc/[0-9]* | wc -l")
                .verify("unhide proc   # if the unhide package is installed"),
        );
    }
}

/// Processes that were in /proc both before and after `ps` ran but that `ps` did not show, and
/// processes `ps` showed that /proc does not list: (hidden from ps, hidden from /proc).
pub fn ps_differences(
    before: &HashSet<u32>,
    ps: &HashSet<u32>,
    after: &HashSet<u32>,
) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let hidden_from_ps = before.iter().filter(|p| after.contains(p) && !ps.contains(p)).copied().collect();
    let hidden_from_proc = ps.iter().filter(|p| !before.contains(p) && !after.contains(p)).copied().collect();
    (hidden_from_ps, hidden_from_proc)
}

fn check_ps_view(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(ps) = crate::external_tools::find_binary("ps") else { return };
    let before: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let Ok(out) = crate::external_tools::run_capture(&ps, &["-e", "-o", "pid="], 30) else { return };
    if out.status != Some(0) {
        return;
    }
    let listed: HashSet<u32> = out.stdout.lines().filter_map(|l| l.trim().parse().ok()).collect();
    let after: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let (from_ps, mut from_proc) = ps_differences(&before, &listed, &after);
    // short-lived processes (such as ps itself) have exited by now
    from_proc.retain(|p| ctx.sys.exists(format!("/proc/{p}/status")));
    for (pids, what) in [
        (from_ps, "ps does not show it although /proc lists it"),
        (from_proc, "ps shows it although the /proc listing does not"),
    ] {
        for pid in pids.into_iter().take(20) {
            let info = crate::procinfo::read_proc(ctx.sys, pid);
            let about = format!(
                "{}: {what}",
                info.as_ref().map_or_else(
                    || format!("a process that cannot be read {}", crate::finding::UNKNOWN),
                    |p| p.subject(ctx)
                )
            );
            let command = info
                .map(|p| format!("exe={} cmdline=\"{}\"", p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300)))
                .unwrap_or_default();
            col.push(
                Finding::new(Severity::High, MODULE, "NET-HIDDEN-PS", format!("Process lists disagree about PID {pid}"))
                    .evidence(format!("PID {pid}: {what}\n{command}"))
                    .about([about])
                    .description("Two ways of listing processes give different answers. A replaced ps program or a rootkit that filters one of the lists causes this.")
                    .verify(Verify::cmd("ps -p").arg(pid).fixed("-f").then(Verify::cmd("ls -d").arg(format!("/proc/{pid}"))))
                    .verify("dpkg --verify procps"),
            );
        }
    }
}

pub(crate) fn names_match(a0: &str, exe_b: &str) -> bool {
    if a0.is_empty() || exe_b.is_empty() {
        return true;
    }
    a0 == exe_b || exe_b.starts_with(a0) || a0.starts_with(exe_b) || exe_b.ends_with(&format!("-{a0}"))
}

/// Resolve argv[0] to a real file (through the PATH folders and links).
fn resolve_argv0(ctx: &ScanCtx, argv0: &str) -> Option<String> {
    let candidates: Vec<String> = if argv0.starts_with('/') {
        vec![argv0.to_string()]
    } else {
        ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
            .iter()
            .map(|d| format!("{d}/{argv0}"))
            .collect()
    };
    for c in candidates {
        if let Ok(real) = ctx.sys.canonicalize_real(&ctx.sys.path(&c)) {
            return Some(ctx.sys.display(&real));
        }
    }
    None
}

fn check_masquerade(ctx: &ScanCtx, col: &mut Collector) {
    let cfg = ctx.cfg;
    let own = crate::procinfo::own_exe(ctx.sys);
    for p in ctx.processes {
        if p.state == 'Z' || (own.is_some() && p.exe_path() == own.as_deref()) {
            continue;
        }
        let kthread_like = |n: &str| cfg.kernel_thread_prefixes.iter().any(|k| n.starts_with(k.as_str()));
        if p.is_kernel_thread() {
            // NVIDIA's driver names this thread "vidmem lazy free"
            let nvidia = p.comm.starts_with("vidmem lazy")
                && ctx.sys.read_string("/proc/modules").is_ok_and(|m| m.lines().any(|l| l.starts_with("nvidia ")));
            if !kthread_like(&p.comm) && !nvidia {
                col.push(
                    Finding::new(Severity::Low, MODULE, "NET-KTHREAD-NAME", format!("Unusual kernel thread name: [{}]", p.comm))
                        .evidence(format!("PID {} PPID {} namn [{}]", p.pid, p.ppid, p.comm))
                        .description("The kernel thread has a name that is not among the known prefixes. Often a driver missing from the list, but rootkit modules can start their own threads.")
                        .verify(Verify::cmd("cat").arg(format!("/proc/{}/stack", p.pid)))
                        .verify("lsmod; dmesg | tail -50"),
                );
            }
            continue;
        }

        if p.name_erased() {
            let program = p.exe_basename().unwrap_or("?");
            col.push(
                Finding::new(Severity::High, MODULE, "NET-NAME-ERASED", format!("A process wiped its name and command line: {program}"))
                    .evidence(format!("PID {} UID {} exe={}\nits name and its command line are empty", p.pid, p.uid, p.exe.as_deref().unwrap_or("?")))
                    .about([format!("{} {}: calls itself nothing]", p.subject(ctx), crate::procinfo::CLAIM)])
                    .description("Every program starts with a name and a command line. This one erased both, so that a process list shows nothing to know it by. Malware such as Gafgyt does this; ordinary programs have no reason to.")
                    .verify_all(proc_verify_basic(p.pid)),
            );
            continue;
        }

        let argv0 = p.cmdline.first().map(|s| s.as_str()).unwrap_or("");
        let looks_bracketed = argv0.starts_with('[') && argv0.trim_end().ends_with(']');
        let disguise = |n: &str| KTHREAD_DISGUISES.iter().any(|k| n.starts_with(k));
        let fake_kthread_name = p.exe.is_some() && (disguise(&p.comm) || disguise(basename(argv0)));
        if looks_bracketed || fake_kthread_name {
            col.push(
                Finding::new(Severity::Critical, MODULE, "NET-KTHREAD-FAKE", format!("User process disguised as a kernel thread: {}", if looks_bracketed { argv0.to_string() } else { p.comm.clone() }))
                    .evidence(format!("PID {} UID {} exe={} cmdline=\"{}\" comm={}", p.pid, p.uid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 200), p.comm))
                    .about([format!("{} {}: calls itself {}]", p.subject(ctx), crate::procinfo::CLAIM, if looks_bracketed { argv0 } else { p.comm.as_str() })])
                    .description("Real kernel threads have no executable and no command line. A normal process calling itself [kworker/…] or similar is trying to hide in the ps list.")
                    .verify_all(proc_verify_basic(p.pid)),
            );
            continue;
        }

        let (Some(exe_b), false) = (p.exe_basename(), argv0.is_empty()) else { continue };
        if p.exe_deleted() {
            continue;
        }
        // names that systemd's own programs give the processes they start for a task
        if ["(udev-worker)", "(sd-pam)"].contains(&argv0)
            && p.is_program(&["udevadm", "systemd-udevd", "systemd"])
            && p.exe_path().is_some_and(|e| e.starts_with("/usr/"))
        {
            continue;
        }
        let a0_clean = argv0.trim_start_matches('-');
        // argv[0] is the full program path (even with spaces in folder names): nothing is disguised
        if Some(a0_clean) == p.exe_path() || basename(a0_clean) == exe_b {
            continue;
        }
        // an AppImage with its own loader runs it with the program inside the same mount as
        // argv[0], or keeps the AppImage's own name (found by the lab's false-alarm test with
        // Kdenlive)
        if let Some(exe) = p.exe_path().filter(|e| super::common::is_appimage_mount(ctx.sys, e)) {
            let mount: String = exe.split('/').take(3).collect::<Vec<_>>().join("/") + "/";
            if a0_clean.starts_with(&mount) || a0_clean.to_ascii_lowercase().ends_with(".appimage") {
                continue;
            }
        }
        let a0_name = basename(a0_clean.split([':', ' ']).next().unwrap_or(a0_clean));
        if a0_clean == "/proc/self/exe" {
            if !self_started_helper(p, exe_b) {
                col.push(
                    Finding::new(masquerade_level(ctx, p), MODULE, "NET-ARGV0-MASK", format!("Disguised process name: \"{}\" actually runs {exe_b}", p.comm))
                        .evidence(format!("PID {} UID {} argv[0]=\"{}\" comm={} exe={}", p.pid, p.uid, clip(argv0, 120), p.comm, p.exe.as_deref().unwrap_or("?")))
                        .about([format!("{} {}: calls itself {}]", p.subject(ctx), crate::procinfo::CLAIM, p.comm)])
                        .description("The program calls itself \"/proc/self/exe\", as Chromium helpers do, but shows another name in process lists although it is not an installed program. Malware does this to look like something else.")
                        .verify_all(proc_verify_basic(p.pid)),
                );
            }
            continue;
        }
        // the list approves program files that are installed (or Steam's own client); argv[0] and
        // comm are whatever the process chooses
        let trusted_place =
            p.exe_path().is_some_and(|e| ["/usr/", "/opt/", "/snap/", "/app/"].iter().any(|d| e.starts_with(d)))
                || is_steam_client(p, ctx.processes);
        if (trusted_place && p.is_program(&cfg.allowed_argv0_mismatch)) || names_match(a0_name, exe_b) {
            continue;
        }
        // versioned installs, such as ~/.local/share/<name>/versions/1.2.3, but not when the name
        // is an installed program's, which this would then only be imitating
        if p.exe_path()
            .map(|e| e.contains(&format!("/{a0_name}/")) || e.contains(&format!("/{a0_name}-")))
            .unwrap_or(false)
            && resolve_argv0(ctx, a0_name).is_none()
        {
            continue;
        }
        // interpreters run scripts, so argv[0] can be the script name
        if cfg.is_interpreter(exe_b) || cfg.is_shell(exe_b) {
            continue;
        }
        if let Some(resolved) = resolve_argv0(ctx, a0_clean.split(' ').next().unwrap_or(a0_clean)) {
            if Some(resolved.as_str()) == p.exe_path() || resolved.ends_with(&format!("/{exe_b}")) {
                continue;
            }
        }
        col.push(
            Finding::new(masquerade_level(ctx, p), MODULE, "NET-ARGV0-MASK", format!("Disguised process name: \"{a0_name}\" actually runs {exe_b}"))
                .evidence(format!("PID {} UID {} argv[0]=\"{}\" exe={}", p.pid, p.uid, clip(argv0, 120), p.exe.as_deref().unwrap_or("?")))
                .about([format!("{} {}: calls itself {a0_name}]", p.subject(ctx), crate::procinfo::CLAIM)])
                .description("The name in the command line does not match the binary in /proc/<pid>/exe. Many services change their title on purpose (add them to allowed_argv0_mismatch), but malware does it to look like system processes.")
                .verify_all(proc_verify_basic(p.pid)),
        );
    }
}

/// A disguised program is more severe when it runs as root, holds a connection, or runs straight
/// from the download folder (of no package, not an AppImage). A miner in the offline lab hid
/// under another name without a connection and was only Medium.
fn masquerade_level(ctx: &ScanCtx, p: &ProcInfo) -> Severity {
    let from_downloads = p.claimed().is_none()
        && p.exe_path().is_some_and(|e| {
            !e.to_ascii_lowercase().ends_with(".appimage")
                && super::common::risky_home_place(e, ctx.cfg) == Some("the download folder")
        });
    if p.uid == 0 || !p.socket_fds.is_empty() || from_downloads {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Is a program started as "/proc/self/exe" the helper it appears to be? Chromium, Electron and
/// Steam start their own helpers that way; the process then shows "exe" or the program's own name.
/// Installed programs may use other names.
fn self_started_helper(p: &ProcInfo, exe_name: &str) -> bool {
    // the kernel keeps 15 bytes of a process name
    let own =
        exe_name.as_bytes().starts_with(p.comm.as_bytes()) && (p.comm.len() == exe_name.len() || p.comm.len() == 15);
    let installed = p.exe_path().is_some_and(|e| ["/usr/", "/opt/", "/app/"].iter().any(|d| e.starts_with(d)));
    p.comm == "exe" || own || installed
}

/// Names only real kernel threads have; a normal process with one of these names is trying to hide.
const KTHREAD_DISGUISES: [&str; 18] = [
    "kworker/",
    "ksoftirqd/",
    "migration/",
    "kthreadd",
    "rcu_sched",
    "rcu_preempt",
    "rcu_gp",
    "kswapd",
    "watchdog/",
    "cpuhp/",
    "khugepaged",
    "kdevtmpfs",
    "jbd2/",
    "irq/",
    "kauditd",
    "kcompactd",
    "kblockd",
    "kintegrityd",
];

fn proc_verify_basic(pid: u32) -> Vec<Verify> {
    vec![
        Verify::cmd("ls -l").arg(format!("/proc/{pid}/exe")),
        Verify::cmd("tr '\\0' ' ' <").arg(format!("/proc/{pid}/cmdline")).then(Verify::cmd("echo")),
        Verify::cmd("cat").arg(format!("/proc/{pid}/status")).pipe(Verify::cmd("head -12")),
        Verify::cmd("dpkg -S").output_of(Verify::cmd("readlink -f").arg(format!("/proc/{pid}/exe"))),
    ]
}
