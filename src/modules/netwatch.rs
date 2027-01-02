//! More network checks (part of net_proc): unusual outgoing connections, DNS resolvers and direct
//! DNS traffic, /etc/hosts overrides, ARP spoofing, default routes and sniffing.

use super::net_proc::{Connection, MODULE};
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::mapped::in_writable_place;
use crate::modules::common::{clip, is_steam_port};
use crate::modules::correlate::removed_itself;
use crate::modules::sandboxes::is_steam_client;
use crate::procinfo::ProcInfo;
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;

/// Programs that are expected to talk DNS directly.
const RESOLVERS: [&str; 11] = [
    "systemd-resolved",
    "dnsmasq",
    "unbound",
    "named",
    "NetworkManager",
    "tailscaled",
    "avahi-daemon",
    "dnscrypt-proxy",
    "kresd",
    "pdns_recursor",
    "connmand",
];

/// Is this an internet address: one that can be reached across the internet, and not this machine,
/// the local network, a VPN or carrier range, or a range set aside and never routed?
///
/// Not public (IPv4): `0.0.0.0/8`, `10/8`, `100.64/10` (carrier-grade NAT, Tailscale), `127/8`,
/// `169.254/16`, `172.16/12`, `192.0.0.0/24` (protocol assignments, DS-Lite), `192.168/16`,
/// `198.18/15` (benchmarking, which proxy programs use for their fake addresses), multicast
/// `224/4` and everything from `240/4` (reserved, broadcast).
///
/// Not public (IPv6): `::`, `::1`, `fe80::/10`, `fec0::/10` (site-local, retired), `fc00::/7`,
/// `ff00::/8`; an address that carries an IPv4 one (mapped `::ffff:a.b.c.d`, compatible `::a.b.c.d`,
/// NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is as public as that address.
///
/// The ranges for documentation (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`, `2001:db8::/32`)
/// count as public on purpose: the tests and the offline lab use them as "the internet".
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(o[0] == 0
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_multicast()
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (18..20).contains(&o[1])))
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_public(&IpAddr::V4(m));
            }
            let s = v.segments();
            // an IPv4 address inside: IPv4-compatible (::a.b.c.d), NAT64, 6to4
            let from_words = |high: u16, low: u16| {
                std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
            };
            let carried = if (s[..6] == [0; 6] && (s[6] != 0 || s[7] > 1)) || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                Some(from_words(s[6], s[7]))
            } else if s[0] == 0x2002 {
                Some(from_words(s[1], s[2]))
            } else {
                None
            };
            if let Some(inner) = carried {
                return is_public(&IpAddr::V4(inner));
            }
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] & 0xfe00) == 0xfc00)
        }
    }
}

pub(crate) fn run(ctx: &ScanCtx, col: &mut Collector, of_no_package: &BTreeSet<String>) {
    let resolvers = check_resolv_conf(ctx, col);
    check_outbound(ctx, col, &resolvers, of_no_package);
    check_raw_sockets(ctx, col, of_no_package);
    check_hosts(ctx, col);
    check_arp_and_routes(ctx, col);
    check_promiscuous(ctx, col);
    check_nat(ctx, col);
    check_packet_sockets(ctx, col);
    check_name_broadcasts(col);
    check_route_tables(ctx, col);
    super::firewall::run(ctx, col);
}

/// LLMNR (port 5355) and multicast DNS answered by systemd-resolved: names are resolved on the local
/// network, where anyone may answer.
fn check_name_broadcasts(col: &mut Collector) {
    let mut lines: Vec<String> = col
        .inventory
        .connections
        .iter()
        .filter(|c| {
            c.listening
                && c.proto.starts_with("udp")
                && (c.local_port == 5355 || c.local_port == 5353 && c.process.as_deref() == Some("systemd-resolve"))
        })
        .map(|c| {
            format!(
                "{} port {} ({}) {}",
                c.proto,
                c.local_port,
                if c.local_port == 5355 { "LLMNR" } else { "mDNS" },
                c.process.as_deref().unwrap_or("")
            )
        })
        .collect();
    lines.sort();
    lines.dedup();
    if !lines.is_empty() {
        col.push(
            Finding::new(Severity::Info, MODULE, "NET-LLMNR", "Names are also looked up by asking the local network (LLMNR)")
                .evidence(lines.join("\n"))
                .about(&lines)
                .description("On a network you do not control, another computer can answer such questions with its own address. Set LLMNR=no (and MulticastDNS=no) in /etc/systemd/resolved.conf if you do not need it.")
                .verify("resolvectl status"),
        );
    }
}

/// Routes outside the main tables, from `ip -j route show table all`: (expected, other). Tailscale's
/// and wg-quick's own tables are expected.
pub fn separate_routes(json: &str) -> (Vec<String>, Vec<String>) {
    let Ok(serde_json::Value::Array(routes)) = serde_json::from_str::<serde_json::Value>(json) else {
        return (Vec::new(), Vec::new());
    };
    let mut tables: BTreeMap<(String, String), (usize, bool)> = BTreeMap::new();
    for r in &routes {
        let get = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let table = get("table");
        if ["", "main", "local", "default", "254", "255", "253"].contains(&table)
            || ["local", "broadcast", "unreachable", "anycast"].contains(&get("type"))
        {
            continue;
        }
        let entry = tables.entry((table.to_string(), get("dev").to_string())).or_default();
        entry.0 += 1;
        entry.1 |= get("dst") == "default";
    }
    let (mut expected, mut other) = (Vec::new(), Vec::new());
    for ((table, device), (count, everything)) in tables {
        let line = format!(
            "table {table} through {device}: {count} route(s){}",
            if everything { ", including all traffic" } else { "" }
        );
        let tailscale = table == "52" && device.starts_with("tailscale");
        let wireguard = table == "51820" && !device.is_empty();
        if tailscale || wireguard {
            expected.push(format!("{line} ({})", if tailscale { "Tailscale" } else { "WireGuard" }));
        } else {
            other.push(line);
        }
    }
    (expected, other)
}

fn check_route_tables(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(ip) = crate::external_tools::find_binary("ip") else { return };
    let Ok(out) = crate::external_tools::run_capture(&ip, &["-j", "route", "show", "table", "all"], 20) else { return };
    let (expected, other) = separate_routes(&out.stdout);
    if !expected.is_empty() {
        col.note(format!("VPN routing tables: {}", expected.join("; ")));
    }
    if !other.is_empty() {
        col.push(
            Finding::new(Severity::Low, MODULE, "NET-ROUTE-TABLE", "Some traffic takes separate routing tables")
                .evidence(clip(&other.join("\n"), 900))
                .about(&other)
                .description("Routing rules can send chosen traffic a different way than the ordinary routes show, for example through a tunnel. VPNs and containers do this; check that you know each one.")
                .verify("ip rule show; ip route show table all"),
        );
    }
}

/// Protocols with which a raw socket can send packets that look like any kind of connection: TCP,
/// UDP and "anything" (IPPROTO_RAW).
pub const SENDING: [u16; 3] = [6, 17, 255];

/// A raw socket's protocol, by name.
pub(crate) fn protocol_name(number: u16) -> String {
    match number {
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        255 => "any protocol".into(),
        other => format!("protocol {other}"),
    }
}

/// The raw sockets in /proc/net/raw or raw6, as (protocol, local address, user id, inode). The kernel
/// writes the protocol where other tables have the local port.
pub fn raw_sockets(text: &str, v6: bool) -> Vec<(u16, IpAddr, u32, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let local = super::net_proc::parse_hex_addr(f.get(1)?, v6).ok()?;
            Some((local.port(), local.ip(), f.get(7)?.parse().ok()?, f.get(9)?.parse().ok()?))
        })
        .collect()
}

/// The raw sockets one program holds.
#[derive(Default)]
struct Holding<'a> {
    processes: Vec<&'a ProcInfo>,
    protocols: BTreeSet<u16>,
    sockets: BTreeSet<u64>,
}

/// Raw sockets: a program with one builds its own packets, which the connection tables do not show.
/// Mirai and similar malware scan for new victims this way.
/// A raw socket as it is looked at again ([`super::net_proc::orphans`]): IPv6 or not, its protocol
/// and its address.
type RawKey = (bool, u16, IpAddr);
/// Raw sockets as (what they are, inode).
type RawSockets = Vec<(RawKey, u64)>;

/// The raw sockets of a look: by what they are, with the process that holds each.
fn raw_look(ctx: &ScanCtx) -> Option<BTreeMap<RawKey, Option<u32>>> {
    let owners = crate::procinfo::socket_owners(ctx.sys)?;
    let mut all = Vec::new();
    for (file, v6) in [("/proc/net/raw", false), ("/proc/net/raw6", true)] {
        match ctx.sys.read_string(file) {
            Ok(text) => all.extend(
                raw_sockets(&text, v6)
                    .into_iter()
                    .map(|(protocol, address, _, inode)| ((v6, protocol, address), owners.get(&inode).copied())),
            ),
            Err(e) if e.is_not_found() => {}
            Err(_) => return None,
        }
    }
    Some(super::net_proc::orphans::by_identity(all))
}

/// The raw sockets without an owner, confirmed on the running system: those still without one, and
/// those whose owner turned up, with it.
fn confirm_raw(
    ctx: &ScanCtx,
    col: &mut Collector,
    unowned: Vec<(RawKey, u64)>,
) -> (RawSockets, Vec<(RawKey, u64, u32)>) {
    use super::net_proc::orphans;
    if unowned.is_empty() || !ctx.sys.is_live() {
        return (unowned, Vec::new());
    }
    let keys: Vec<RawKey> = unowned.iter().map(|(k, _)| *k).collect::<BTreeSet<_>>().into_iter().collect();
    let confirmed = orphans::confirm(keys, orphans::PAUSE, || raw_look(ctx));
    if confirmed.gone > 0 {
        col.note(format!(
            "{} raw socket(s) had no owner process only for a moment (opened or closed while the scan read the processes) \u{2013} not reported",
            confirmed.gone
        ));
    }
    let late = unowned
        .iter()
        .filter_map(|(k, inode)| confirmed.owned.iter().find(|(o, _)| o == k).map(|(_, pid)| (*k, *inode, *pid)))
        .collect();
    (unowned.into_iter().filter(|(k, _)| confirmed.unowned.contains(k)).collect(), late)
}

fn check_raw_sockets(ctx: &ScanCtx, col: &mut Collector, of_no_package: &BTreeSet<String>) {
    // the owners that turned up only when the raw sockets were looked at again; declared before
    // `found`, which holds them
    #[allow(clippy::needless_late_init)]
    let later: Vec<ProcInfo>;
    let mut found: BTreeMap<String, Holding> = BTreeMap::new();
    let mut unowned: RawSockets = Vec::new();
    let mut cmdlines = super::net_proc::Cmdlines::default();
    for (file, v6) in [("/proc/net/raw", false), ("/proc/net/raw6", true)] {
        let Ok(text) = ctx.sys.read_string(file) else { continue };
        for (protocol, address, uid, inode) in raw_sockets(&text, v6) {
            let owners: Vec<&ProcInfo> =
                ctx.processes.iter().filter(|p| p.socket_fds.iter().any(|(_, i)| *i == inode)).collect();
            let first = owners.first().copied();
            col.inventory.connections.push(Connection {
                proto: if v6 { "raw6".into() } else { "raw".into() },
                local_addr: address.to_string(),
                local_port: 0,
                remote_addr: if v6 { "::".into() } else { "0.0.0.0".into() },
                remote_port: 0,
                state: protocol_name(protocol),
                listening: false,
                uid,
                inode,
                pid: first.map(|p| p.pid),
                process: first.map(|p| p.display_name()),
                cmdline: first.map(|p| cmdlines.of(p)),
                exe: first.and_then(|p| p.exe.clone()),
            });
            if owners.is_empty() && SENDING.contains(&protocol) {
                unowned.push(((v6, protocol, address), inode));
            }
            for p in owners {
                let program = p.exe_path().map(str::to_string).unwrap_or_else(|| p.display_name());
                let entry = found.entry(program).or_default();
                if !entry.processes.iter().any(|known| known.pid == p.pid) {
                    entry.processes.push(p);
                }
                entry.protocols.insert(protocol);
                entry.sockets.insert(inode);
            }
        }
    }
    let (unowned, late) = confirm_raw(ctx, col, unowned);
    later = late
        .iter()
        .filter(|(_, _, pid)| !ctx.processes.iter().any(|p| p.pid == *pid))
        .filter_map(|(_, _, pid)| crate::procinfo::read_proc(ctx.sys, *pid))
        .collect();
    for ((_, protocol, _), inode, pid) in late {
        let Some(p) = ctx.processes.iter().chain(&later).find(|p| p.pid == pid) else { continue };
        if let Some(c) = col.inventory.connections.iter_mut().find(|c| c.inode == inode && c.proto.starts_with("raw")) {
            (c.pid, c.process, c.cmdline, c.exe) =
                (Some(p.pid), Some(p.display_name()), Some(cmdlines.of(p)), p.exe.clone());
        }
        let program = p.exe_path().map(str::to_string).unwrap_or_else(|| p.display_name());
        let entry = found.entry(program).or_default();
        if !entry.processes.iter().any(|known| known.pid == p.pid) {
            entry.processes.push(p);
        }
        entry.protocols.insert(protocol);
        entry.sockets.insert(inode);
    }
    let unowned: BTreeSet<(u16, u64)> =
        unowned.into_iter().map(|((_, protocol, _), inode)| (protocol, inode)).collect();
    for (program, Holding { processes, protocols, sockets }) in found {
        let Some(first) = processes.first() else { continue };
        let sends = protocols.iter().any(|p| SENDING.contains(p));
        // a container's own files are not the host's
        let foreign = of_no_package.contains(&program) && first.claimed().is_none();
        let interpreter = first.candidate_names().iter().any(|n| ctx.cfg.is_interpreter(n));
        let severity = match (foreign, sends) {
            (true, true) => Severity::High,
            (true, false) => Severity::Low,
            (false, true) if interpreter => Severity::Medium,
            // installed programs that run the network
            _ => continue,
        };
        let names: Vec<String> = protocols.iter().map(|p| protocol_name(*p)).collect();
        let pids: Vec<String> = processes.iter().take(10).map(|p| p.pid.to_string()).collect();
        col.push(
            Finding::new(severity, MODULE, "NET-RAW-SOCKET", format!("Program sends network packets it builds itself: {program}"))
                .evidence(format!(
                    "PID {} UID {} exe={}\ncmdline=\"{}\"\nraw socket(s) for {}: {}, held by PID {}",
                    first.pid,
                    first.uid,
                    first.exe.as_deref().unwrap_or("?"),
                    clip(&first.cmdline_str(), 300),
                    names.join(", "),
                    sockets.len(),
                    pids.join(", ")
                ))
                .about(processes.iter().map(|p| format!("{} raw socket for {}", p.subject(ctx), names.join(", "))))
                .description("With a raw socket a program writes packets itself, and the connections it makes that way appear in no list of connections. Botnets such as Mirai scan for new victims like this; ping, network tools and VPNs use raw sockets too. Check the program.")
                .verify("ss -w -a -p")
                .verify("cat /proc/net/raw /proc/net/raw6")
                .verify(Verify::cmd("ls -l").arg(format!("/proc/{}/exe", first.pid))),
        );
    }
    if !unowned.is_empty() {
        let (severity, why) = if ctx.privileged {
            (Severity::High, "no process owns them, although the scan runs as root")
        } else {
            (Severity::Low, "their owners can only be seen as root")
        };
        let names: BTreeSet<String> = unowned.iter().map(|(p, _)| protocol_name(*p)).collect();
        col.push(
            Finding::new(severity, MODULE, "NET-RAW-SOCKET", "Something sends network packets it builds itself")
                .evidence(format!("{} raw socket(s) for {}; {why}", unowned.len(), names.into_iter().collect::<Vec<_>>().join(", ")))
                .about((1..=unowned.len()).map(|n| format!("raw socket {n} without an owner {}", crate::finding::UNKNOWN)))
                .description("With a raw socket a program writes packets itself, and the connections it makes that way appear in no list of connections. Run the scan as root to learn which program holds it.")
                .verify("ss -w -a -p")
                .verify("cat /proc/net/raw /proc/net/raw6"),
        );
    }
}

/// Programs that open raw packet sockets to manage the network.
const NETWORK_SERVICES: [&str; 11] = [
    "NetworkManager",
    "wpa_supplicant",
    "iwd",
    "dhclient",
    "dhcpcd",
    "systemd-networkd",
    "dnsmasq",
    "lldpd",
    "hostapd",
    "avahi-autoipd",
    "ModemManager",
];

/// (protocol, inode) of the sockets in /proc/net/packet that receive raw network frames.
pub fn packet_sockets(text: &str) -> Vec<(u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((u16::from_str_radix(f.get(3)?, 16).ok()?, f.get(8)?.parse().ok()?))
        })
        .collect()
}

/// Raw packet sockets that see all traffic, as used by tcpdump and other sniffers.
/// What a packet socket of this protocol reads, for the protocols that are judged.
fn packet_protocol(protocol: u16) -> Option<&'static str> {
    match protocol {
        0x0003 => Some("all protocols"),
        0x0800 => Some("IPv4"),
        0x86dd => Some("IPv6"),
        _ => None,
    }
}

fn check_packet_sockets(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(text) = ctx.sys.read_string("/proc/net/packet") else { return };
    let mut seen = BTreeSet::new();
    let mut unowned: Vec<(u16, u64)> = Vec::new();
    for (protocol, inode) in packet_sockets(&text) {
        // all protocols, or IPv4 or IPv6 alone (BPFDoor's listener reads IP packets); ARP and
        // 802.1X are left out
        let Some(what) = packet_protocol(protocol) else { continue };
        let owners: Vec<_> = ctx.processes.iter().filter(|p| p.socket_fds.iter().any(|(_, i)| *i == inode)).collect();
        // a DHCP client's IPv4 socket cannot be told apart from others without root: only the
        // sockets for all protocols are counted then
        if owners.is_empty() && (protocol == 0x0003 || ctx.privileged) {
            unowned.push((protocol, inode));
        }
        for p in owners {
            sniffer(ctx, col, p, what, inode, &mut seen);
        }
    }
    // on the running system, confirmed before they are reported; an owner that turns up is
    // judged as the others
    if !unowned.is_empty() && ctx.sys.is_live() {
        use super::net_proc::orphans;
        let keys: Vec<u16> = unowned.iter().map(|(p, _)| *p).collect::<BTreeSet<_>>().into_iter().collect();
        let confirmed = orphans::confirm(keys, orphans::PAUSE, || {
            let owners = crate::procinfo::socket_owners(ctx.sys)?;
            let text = ctx.sys.read_string("/proc/net/packet").ok()?;
            Some(orphans::by_identity(
                packet_sockets(&text).into_iter().map(|(p, inode)| (p, owners.get(&inode).copied())),
            ))
        });
        for (protocol, pid) in &confirmed.owned {
            let found = ctx
                .processes
                .iter()
                .find(|p| p.pid == *pid)
                .cloned()
                .or_else(|| crate::procinfo::read_proc(ctx.sys, *pid));
            let (Some(p), Some(what)) = (found, packet_protocol(*protocol)) else { continue };
            for (_, inode) in unowned.iter().filter(|(q, _)| q == protocol) {
                sniffer(ctx, col, &p, what, *inode, &mut seen);
            }
        }
        if confirmed.gone > 0 {
            col.note(format!(
                "{} raw packet socket(s) had no owner process only for a moment (opened or closed while the scan read the processes) \u{2013} not reported",
                confirmed.gone
            ));
        }
        unowned.retain(|(p, _)| confirmed.unowned.contains(p));
    }
    let unowned = unowned.len();
    if unowned > 0 {
        let (severity, why) = if ctx.privileged {
            (Severity::High, "no process owns it, although the scan runs as root")
        } else {
            (Severity::Low, "its owner can only be seen as root")
        };
        col.push(
            Finding::new(severity, MODULE, "NET-SNIFFER", "Something reads all network traffic")
                .evidence(format!("{unowned} raw packet socket(s) for all protocols, IPv4 or IPv6; {why}"))
                .about((1..=unowned).map(|n| format!("raw packet socket {n} without an owner {}", crate::finding::UNKNOWN)))
                .description("A raw packet socket sees every frame on the network card. Run the scan as root to learn which program holds it.")
                .verify("ss -f link -a -p")
                .verify("cat /proc/net/packet"),
        );
    }
}

/// A process that holds a raw packet socket: a finding, unless it is an installed network service
/// or was already told.
fn sniffer(ctx: &ScanCtx, col: &mut Collector, p: &ProcInfo, what: &str, inode: u64, seen: &mut BTreeSet<u32>) {
    let exe = p.exe_path().unwrap_or("");
    let installed = crate::exceptions::is_package_program(exe);
    let name = p.display_name();
    if (installed && p.is_program(&NETWORK_SERVICES)) || !seen.insert(p.pid) {
        return;
    }
    let capture = installed && p.is_program(&["tcpdump", "dumpcap", "tshark", "wireshark"]);
    col.push(
        Finding::new(if capture { Severity::Medium } else { Severity::High }, MODULE, "NET-SNIFFER", format!("Program reads all network traffic: {name}"))
            .pid(p.pid)
            .evidence(format!("PID {} UID {} exe={}\ncmdline=\"{}\"\nraw packet socket ({what}), inode {inode}", p.pid, p.uid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300)))
            .about([p.subject(ctx)])
            .description("A raw packet socket sees every frame on the network card, including unencrypted logins. tcpdump and Wireshark do that when you run them; anything else doing it needs an explanation.")
            .verify("ss -f link -a -p")
            .verify(Verify::cmd("ps -o pid,user,lstart,cmd -p").arg(p.pid)),
    );
}

/// Firewall rules in `nft list ruleset` that redirect traffic. Rules managed by Docker, libvirt and
/// other virtualisation tools are excluded.
pub fn nat_redirects(ruleset: &str) -> Vec<String> {
    use super::firewall::{is_managed as managed, redirects};
    let (mut table, mut chain) = (String::new(), String::new());
    let mut out = Vec::new();
    for line in ruleset.lines().map(|l| l.trim()) {
        if let Some(rest) = line.strip_prefix("table ") {
            table = rest.trim_end_matches('{').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("chain ") {
            chain = rest.trim_end_matches('{').trim().to_string();
        } else if !managed(&table) && !managed(&chain) && redirects(line) {
            out.push(format!("table {table}, chain {chain}: {line}"));
        }
    }
    out
}

/// The rules of [`nat_redirects`] in two parts: those that send what comes from a certain internet
/// address to a port of this computer, and the others.
pub fn redirects_by_source(ruleset: &str) -> (Vec<String>, Vec<String>) {
    let doors = super::firewall::read_ruleset(ruleset).public_redirects;
    nat_redirects(ruleset).into_iter().partition(|r| doors.contains(&super::firewall::without_counter(r)))
}

/// Redirect rules in `iptables-legacy-save` (the old firewall, which `nft` does not show).
pub fn iptables_redirects(saved: &str) -> Vec<String> {
    saved
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("-A ") && (l.contains("-j DNAT") || l.contains("-j REDIRECT")))
        .filter(|l| {
            !l.split_whitespace().nth(1).map(|c| c.starts_with("DOCKER") || c.starts_with("LIBVIRT")).unwrap_or(false)
        })
        .map(|l| format!("iptables-legacy: {l}"))
        .collect()
}

/// A rule without its match counters, which change all the time.
fn without_counters(rule: &str) -> String {
    let mut words = rule.split_whitespace();
    let mut kept = Vec::new();
    while let Some(word) = words.next() {
        match word {
            // "counter packets 3 bytes 180"
            "packets" | "bytes" => drop(words.next()),
            // "[3:180]"
            w if w.starts_with('[')
                && w.ends_with(']')
                && w.contains(':')
                && w.trim_matches(['[', ']']).chars().all(|c| c.is_ascii_digit() || c == ':') => {}
            w => kept.push(w),
        }
    }
    kept.join(" ")
}

fn check_nat(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() || !ctx.privileged {
        return;
    }
    let (saved, failed) = super::firewall::legacy_saved(ctx);
    for why in &failed {
        col.gap(format!("Port forwarding: NOT CHECKED for the old firewall ({why})"));
    }
    let rules: Vec<String> = saved.iter().flat_map(|(_, saved)| iptables_redirects(saved)).collect();
    if !rules.is_empty() {
        col.push(
            Finding::new(Severity::Medium, MODULE, "NET-NAT-REDIRECT", "Old-style iptables rules redirect traffic")
                .evidence(clip(&rules.join("\n"), 1200))
                .about(rules.iter().map(|r| without_counters(r)))
                .description("These rules use the old iptables system, which the usual nftables listing does not show. Debian does not use it by default, so rules there are easy to overlook.")
                .verify("iptables-legacy-save -t nat"),
        );
    }
    let Some(nft) = crate::external_tools::find_binary("nft") else { return };
    let ruleset = match crate::external_tools::run_checked(&nft, &["list", "ruleset"], 30) {
        Ok(text) => text,
        Err(why) => {
            col.gap(format!("Port forwarding: NOT CHECKED – nft could not list the firewall rules ({why}; this needs root with network administration rights)"));
            return;
        }
    };
    let (doors, rules) = redirects_by_source(&ruleset);
    if !doors.is_empty() {
        col.push(
            Finding::new(Severity::Medium, MODULE, "NET-NAT-REDIRECT", "Firewall rules send certain internet addresses to a port of this computer")
                .evidence(clip(&doors.join("\n"), 1200))
                .about(doors.iter().map(|r| without_counters(r)))
                .description("What comes from the address on the internet that a rule names goes to another port than the one it was sent to. Few need that; an intruder uses it to reach a hidden service through a port that looks ordinary to everyone else. If it is yours, the baseline remembers it.")
                .verify("nft list ruleset"),
        );
    }
    if !rules.is_empty() {
        col.push(
            Finding::new(Severity::Low, MODULE, "NET-NAT-REDIRECT", "Firewall rules redirect or forward traffic")
                .evidence(clip(&rules.join("\n"), 1200))
                .about(rules.iter().map(|r| without_counters(r)))
                .description("These rules send incoming or outgoing traffic to another address or port. Port forwarding for your own services does this; an attacker uses it to open a way in or to reroute your connections.")
                .verify("nft list ruleset"),
        );
    }
}

fn describe(c: &Connection) -> String {
    format!(
        "{} {}:{} → {}:{} PID {} ({})",
        c.proto,
        c.local_addr,
        c.local_port,
        c.remote_addr,
        c.remote_port,
        c.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
        clip(c.cmdline.as_deref().unwrap_or("?"), 120)
    )
}

/// The connection's process, for a finding's subject.
fn whose(ctx: &ScanCtx, c: &Connection, name: &str) -> String {
    match c.pid.and_then(|pid| ctx.processes.iter().find(|p| p.pid == pid)) {
        Some(p) => p.subject(ctx),
        None => match c.exe.as_deref() {
            Some(exe) => format!("uid {}: {exe}", c.uid),
            None => format!("uid {}: {name} {}", c.uid, crate::finding::UNKNOWN),
        },
    }
}

/// Does root run this connection's program, with no package having installed it? (Not for a program
/// in a container, whose files are not the host's.)
fn of_root_and_no_package(ctx: &ScanCtx, c: &Connection, of_no_package: &BTreeSet<String>) -> bool {
    let Some(exe) = c.exe.as_deref().map(|e| e.trim_end_matches(" (deleted)")) else { return false };
    let root = match c.pid.and_then(|pid| ctx.processes.iter().find(|p| p.pid == pid)) {
        Some(p) => (p.uid == 0 || p.euid == Some(0)) && p.claimed().is_none(),
        // the user that created the socket
        None => c.uid == 0,
    };
    root && of_no_package.contains(exe)
}

fn in_system_folder(exe: &str) -> bool {
    ["/usr/", "/opt/", "/snap/", "/app/"].iter().any(|d| exe.starts_with(d))
}

/// A local address as the address it is: `::ffff:a.b.c.d` is IPv4.
fn plain_address(text: &str) -> Option<IpAddr> {
    let address: IpAddr = text.parse().ok()?;
    Some(match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    })
}

/// Is this connection one that came in to a service of this computer: is there a listener of the
/// same protocol (`tcp` and `tcp6` are one protocol, as `udp` and `udp6`), on the same local port,
/// at the connection's own local address or at the wildcard of its address family? (An IPv6
/// wildcard also serves IPv4, as a dual-stack socket does.) A port that only some other protocol
/// listens on says nothing: a program may connect out from it.
pub fn came_in_to(listeners: &[&Connection], c: &Connection) -> bool {
    let protocol = |c: &Connection| c.proto.trim_end_matches('6').to_string();
    let local = plain_address(&c.local_addr);
    listeners.iter().any(|l| {
        if protocol(l) != protocol(c) || l.local_port != c.local_port {
            return false;
        }
        match (plain_address(&l.local_addr), local) {
            (Some(at), Some(here)) if at == here => true,
            (Some(at), Some(here)) if at.is_unspecified() => at.is_ipv4() == here.is_ipv4() || at.is_ipv6(),
            _ => false,
        }
    })
}

/// How many different internet addresses one program must be connecting to, on one port, for it to
/// be a sweep.
const SWEEP_HOSTS: usize = 20;

/// One program that connects to many internet addresses on one port.
#[derive(Debug)]
pub struct Sweep<'a> {
    /// The names its processes go by (a program can change its own name).
    pub names: BTreeSet<String>,
    pub port: u16,
    pub hosts: BTreeSet<IpAddr>,
    /// Exactly the connections that were counted: to a public address, `ESTABLISHED` or `SYN_SENT`.
    pub counted: Vec<&'a Connection>,
}

/// Programs that connect, or try to connect, to many different internet addresses on the same
/// port. That is how a worm or a botnet looks for computers to break into (hundreds of SSH ports at
/// once), whatever the port is: port 22 is a usual port for one computer and not for a hundred. Web
/// and DNS ports are left out (a browser has many). They are grouped by the program file, not by
/// the name of the process, which the program can change: by the file's device and inode (`identity`)
/// or, where that is not known, its path; a connection with no known program by its process id.
pub fn sweeps<'a>(conns: &'a [Connection], identity: &dyn Fn(&Connection) -> Option<(u64, u64)>) -> Vec<Sweep<'a>> {
    let mut by: BTreeMap<(String, u16), Vec<&Connection>> = BTreeMap::new();
    for c in conns {
        let outgoing = c.state == "ESTABLISHED" || c.state == "SYN_SENT";
        if c.remote_addr.parse::<IpAddr>().ok().filter(is_public).is_none()
            || !outgoing
            || [53, 80, 443, 853].contains(&c.remote_port)
        {
            continue;
        }
        let program = match (&c.exe, c.pid) {
            (Some(exe), _) => match identity(c) {
                Some((dev, inode)) => format!("file {dev}:{inode}"),
                None => format!("path {exe}"),
            },
            (None, Some(pid)) => format!("process {pid}"),
            (None, None) => "unknown".to_string(),
        };
        by.entry((program, c.remote_port)).or_default().push(c);
    }
    by.into_iter()
        .filter_map(|((_, port), counted)| {
            let hosts: BTreeSet<IpAddr> = counted.iter().filter_map(|c| c.remote_addr.parse().ok()).collect();
            let names = counted.iter().map(|c| c.process.clone().unwrap_or_else(|| "unknown".into())).collect();
            (hosts.len() >= SWEEP_HOSTS).then_some(Sweep { names, port, hosts, counted })
        })
        .collect()
}

fn check_sweeps(ctx: &ScanCtx, col: &mut Collector, conns: &[Connection]) {
    // the file the process runs, as the scan read it from `/proc/<pid>/exe` (also for a process in
    // a container or a namespace of its own, where the path means something else): the same file
    // under any name
    let identity = |c: &Connection| ctx.processes.iter().find(|p| Some(p.pid) == c.pid)?.exe_id;
    for sweep in sweeps(conns, &identity) {
        let Sweep { names, port, hosts, counted } = sweep;
        let name = names.iter().cloned().collect::<Vec<_>>().join(", ");
        // a program of the system's own folders (a Flatpak's /app is not one)
        let installed = counted
            .iter()
            .all(|c| c.exe.as_deref().is_some_and(|e| ["/usr/", "/opt/", "/snap/"].iter().any(|d| e.starts_with(d))));
        // unanswered attempts are what a search for computers to break into looks like; many
        // answered connections to many addresses on one port (a file-sharing program) do not
        let trying = counted.iter().filter(|c| c.state == "SYN_SENT").count() * 2 >= counted.len();
        let severity = if installed {
            Severity::Low
        } else if trying {
            Severity::High
        } else {
            Severity::Medium
        };
        let sample: Vec<String> = hosts.iter().take(5).map(|h| h.to_string()).collect();
        col.push(
            Finding::new(
                severity,
                MODULE,
                "NET-OUTBOUND-SWEEP",
                format!("{name} connects to {} different internet addresses on port {port}", hosts.len()),
            )
            .evidence(format!("{} addresses, for example {}\n{}", hosts.len(), sample.join(", "), counted.iter().take(6).map(|c| describe(c)).collect::<Vec<_>>().join("\n")))
            .about(counted.iter().map(|c| format!("{} sweeps port {port}", whose(ctx, c, c.process.as_deref().unwrap_or("unknown")))))
            .description(if installed {
                "A program of the system connects to many internet addresses on one port. Scanners, mirror tools and peer-to-peer programs do; so does malware looking for computers to break into."
            } else {
                "A program from outside the system folders connects, or tries to connect, to many different internet addresses on the same port. That is how a worm or a botnet looks for computers to break into, for example by trying SSH on hundreds of addresses."
            })
            .verify(Verify::cmd("ss -tunap").pipe(Verify::cmd("grep -F --").arg(names.iter().next().cloned().unwrap_or_default())))
            .verify(Verify::cmd("ss -tn state syn-sent").pipe(Verify::cmd("wc -l"))),
        );
    }
}

fn check_outbound(ctx: &ScanCtx, col: &mut Collector, resolvers: &BTreeSet<String>, of_no_package: &BTreeSet<String>) {
    let conns = col.inventory.connections.clone();
    check_sweeps(ctx, col, &conns);
    let listeners: Vec<&Connection> = conns.iter().filter(|c| c.listening).collect();
    let mut unusual: BTreeMap<String, Vec<&Connection>> = BTreeMap::new();
    let mut dns: BTreeMap<String, Vec<&Connection>> = BTreeMap::new();
    for c in &conns {
        // an unanswered attempt counts for a program outside the system folders: a bot whose
        // server is gone keeps trying
        let trying = c.state == "SYN_SENT" && !c.exe.as_deref().is_some_and(in_system_folder);
        if !(c.state == "ESTABLISHED" || trying) || came_in_to(&listeners, c) {
            continue;
        }
        let Ok(remote) = c.remote_addr.parse::<IpAddr>() else { continue };
        let name = c.process.clone().unwrap_or_else(|| "unknown".into());
        if c.remote_port == 53 {
            let resolver = c.exe.as_deref().is_some_and(|e| {
                ["/usr/", "/opt/", "/snap/"].iter().any(|d| e.starts_with(d))
                    && crate::procinfo::is_program_path(e, &RESOLVERS)
            });
            if !resolver && !resolvers.contains(&c.remote_addr) && !remote.is_loopback() {
                dns.entry(name).or_default().push(c);
            }
            continue;
        }
        if !is_public(&remote) || ctx.cfg.common_remote_ports.contains(&c.remote_port) {
            continue;
        }
        // a trusted name means nothing for a program of no package that root runs
        if ctx.cfg.is_listen_process_allowed(&name, c.exe.as_deref()) && !of_root_and_no_package(ctx, c, of_no_package)
        {
            continue;
        }
        unusual.entry(name).or_default().push(c);
    }
    for (name, list) in unusual {
        let odd_place = list.iter().any(|c| !c.exe.as_deref().is_some_and(in_system_folder));
        let root = list.iter().any(|c| c.uid == 0);
        let ports: BTreeSet<u16> = list.iter().map(|c| c.remote_port).collect();
        // the Steam client talking to Steam's game ports; its folder belongs to the user, so Low
        let steam = list.iter().all(|c| {
            is_steam_port(c.remote_port)
                && c.pid
                    .is_some_and(|pid| ctx.processes.iter().any(|p| p.pid == pid && is_steam_client(p, ctx.processes)))
        });
        let root_unpackaged = list.iter().any(|c| of_root_and_no_package(ctx, c, of_no_package));
        // the program deleted its own file (from a place users can write to), or never had one
        let no_file = list.iter().filter_map(|c| ctx.processes.iter().find(|p| Some(p.pid) == c.pid)).any(|p| {
            p.exe_path().is_some_and(|e| in_writable_place(e) || e.starts_with("/memfd:")) && removed_itself(ctx, p)
        });
        let severity = if root_unpackaged || no_file {
            Severity::High
        } else if !steam && (odd_place || root) {
            Severity::Medium
        } else {
            Severity::Low
        };
        let ports: Vec<String> = ports.iter().take(8).map(|p| p.to_string()).collect();
        col.push(
            Finding::new(severity, MODULE, "NET-OUTBOUND-UNUSUAL", format!("Outgoing connections to unusual ports: {name}"))
                .evidence(format!("remote port(s) {}\n{}", ports.join(", "), list.iter().take(12).map(|c| describe(c)).collect::<Vec<_>>().join("\n")))
                .about(list.iter().map(|c| format!("{} port {}", whose(ctx, c, &name), c.remote_port)))
                .description(if no_file {
                    "A program whose file is gone from the disk connects, or tries to connect, to computers on the internet. Malware removes its file after it starts so that there is nothing to find; then it calls home. Check the program and the address."
                } else if root_unpackaged {
                    "A program that no package installed runs as root and connects, or tries to connect, to computers on the internet, on ports that normal web, mail, SSH and time services don't use. Software installed by hand does this; so do botnets and remote-control back doors that gained root. Check the program and the address."
                } else if steam {
                    "Steam connects to its game servers on these ports."
                } else {
                    "The program connects, or tries to connect, to computers on the internet on ports that normal web, mail, SSH and time services don't use. Games and chat programs do this; so do botnets and remote-control backdoors. Check the program and the address."
                })
                .verify(Verify::cmd("ss -tunap").pipe(Verify::cmd("grep -F --").arg(&name)))
                .verify(Verify::cmd("getent hosts").arg(list.first().map(|c| c.remote_addr.as_str()).unwrap_or(""))),
        );
    }
    for (name, list) in dns {
        col.push(
            Finding::new(Severity::Medium, MODULE, "NET-DNS-DIRECT", format!("Direct DNS traffic that bypasses the system resolver: {name}"))
                .evidence(list.iter().take(12).map(|c| describe(c)).collect::<Vec<_>>().join("\n"))
                .about(list.iter().map(|c| format!("{} asks {} port {}", whose(ctx, c, &name), c.remote_addr, c.remote_port)))
                .description("A program talks DNS to a server that is not the system's resolver. Some programs do this on purpose, but it is also how DNS tunnelling hides data and commands in DNS queries.")
                .verify(Verify::cmd("ss -tunap").pipe(Verify::cmd("grep -F --").arg(&name)))
                .verify("resolvectl status 2>/dev/null; cat /etc/resolv.conf"),
        );
    }
}

fn check_resolv_conf(ctx: &ScanCtx, col: &mut Collector) -> BTreeSet<String> {
    let path = "/etc/resolv.conf";
    let Ok(text) = ctx.sys.read_string(path) else { return BTreeSet::new() };
    let servers: BTreeSet<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|s| s.trim().split('%').next().unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(target) = ctx.sys.read_link(path) {
        if ctx.cfg.is_temp_path(&ctx.sys.resolve_link_target(path, &target)) || target.starts_with("/home/") {
            col.push(
                Finding::new(Severity::High, MODULE, "NET-RESOLVER", "/etc/resolv.conf points to an unusual place")
                    .path(path)
                    .evidence(format!("{path} -> {target}"))
                    .about([format!("{path} -> {target}")])
                    .description("Whoever controls the file decides where every name lookup goes.")
                    .verify("ls -l /etc/resolv.conf"),
            );
        }
    }
    if let Ok(m) = ctx.sys.metadata(path) {
        if crate::perms::others_write(m.mode()) {
            col.push(
                Finding::new(Severity::High, MODULE, "NET-RESOLVER", "/etc/resolv.conf can be changed by everyone")
                    .evidence(format!("mode {:o}", crate::perms::bits(m.mode())))
                    .description("Any user can redirect all name lookups.")
                    .verify("stat /etc/resolv.conf"),
            );
        }
    }
    let unknown: Vec<&String> = servers
        .iter()
        .filter(|s| {
            s.parse::<IpAddr>().map(|ip| is_public(&ip)).unwrap_or(false) && !ctx.cfg.trusted_resolvers.contains(s)
        })
        .collect();
    if !unknown.is_empty() {
        col.push(
            Finding::new(Severity::Medium, MODULE, "NET-RESOLVER", "Unknown DNS server on the internet")
                .path(path)
.evidence(format!("{path}: {}", unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")))
                .about(unknown.iter().map(|s| format!("{path}: {s}")))
                .description("The resolver is a public server that is not one of the well-known ones. It can see and change every name lookup. If your provider or VPN gave you this address, add it to trusted_resolvers.")
                .verify("cat /etc/resolv.conf; resolvectl status 2>/dev/null"),
        );
    }
    servers
}

/// Names whose redirection would let an attacker serve fake updates or hide.
const PROTECTED_DOMAINS: [&str; 9] = [
    "debian.org",
    "github.com",
    "githubusercontent.com",
    "kernel.org",
    "letsencrypt.org",
    "virustotal.com",
    "clamav.net",
    "pypi.org",
    "docker.io",
];

/// Is this one of those names, or a name below one, that no hosts file should redirect?
fn is_protected(name: &str) -> bool {
    PROTECTED_DOMAINS.iter().any(|d| name == *d || name.ends_with(&format!(".{d}")))
}

fn check_hosts(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(text) = ctx.sys.read_string("/etc/hosts") else { return };
    let hits: Vec<String> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| l.split_whitespace().skip(1).any(|n| is_protected(&n.to_lowercase())))
        .map(|l| l.to_string())
        .collect();
    if !hits.is_empty() {
        let about: Vec<String> = hits
            .iter()
            .flat_map(|line| {
                let mut words = line.split_whitespace();
                let address = words.next().unwrap_or("");
                words
                    .map(|name| name.to_lowercase())
                    .filter(|n| is_protected(n))
                    .map(move |name| format!("{name} -> {address}"))
            })
            .collect();
        col.push(
            Finding::new(Severity::High, MODULE, "NET-HOSTS-OVERRIDE", "/etc/hosts redirects update or security sites")
                .evidence(hits.join("\n"))
                .about(about)
                .description("Entries in /etc/hosts override DNS. Redirecting Debian, GitHub or security sites can block updates or serve fake ones. Ad-blocking host lists should not contain these.")
                .verify("grep -nE 'debian|github|kernel|virustotal|clamav|pypi|docker' /etc/hosts"),
        );
    }
}

/// Default gateways from /proc/net/route: (interface, gateway, metric).
pub fn default_routes(text: &str) -> Vec<(String, Ipv4Addr, u32)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
                return None;
            }
            let gw = u32::from_str_radix(f[2], 16).ok()?;
            if gw == 0 {
                return None;
            }
            Some((f[0].to_string(), Ipv4Addr::from(gw.to_ne_bytes()), f[6].parse().unwrap_or(0)))
        })
        .collect()
}

fn check_arp_and_routes(ctx: &ScanCtx, col: &mut Collector) {
    let routes = ctx.sys.read_string("/proc/net/route").map(|t| default_routes(&t)).unwrap_or_default();
    let mut per_metric: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    for (dev, gw, metric) in &routes {
        per_metric.entry(*metric).or_default().insert(format!("{gw} via {dev}"));
    }
    if let Some((metric, list)) = per_metric.iter().find(|(_, l)| l.len() > 1) {
        col.push(
            Finding::new(Severity::Medium, MODULE, "NET-ROUTE-DEFAULT", "Two default gateways with the same priority")
                .evidence(format!("metric {metric}: {}", list.iter().cloned().collect::<Vec<_>>().join(", ")))
                .about(list.iter().map(|gateway| format!("metric {metric}: {gateway}")))
                .description("Traffic is split between two gateways. That happens with some network setups, but an added gateway can also send your traffic through an attacker.")
                .verify("ip route show"),
        );
    }
    let Ok(arp) = ctx.sys.read_string("/proc/net/arp") else { return };
    let mut by_mac: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for line in arp.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[2] == "0x0" || f[3] == "00:00:00:00:00:00" {
            continue;
        }
        by_mac.entry((f[3].to_lowercase(), f[5].to_string())).or_default().insert(f[0].to_string());
    }
    for ((mac, dev), ips) in by_mac {
        if ips.len() < 2 {
            continue;
        }
        let gateway = routes.iter().any(|(_, gw, _)| ips.contains(&gw.to_string()));
        col.push(
            Finding::new(if gateway { Severity::High } else { Severity::Low }, MODULE, "NET-ARP-DUPLICATE", format!("Several addresses share one hardware address on {dev}"))
                .evidence(format!("{mac}: {}{}", ips.iter().cloned().collect::<Vec<_>>().join(", "), if gateway { " (includes the default gateway)" } else { "" }))
                .about(ips.iter().map(|ip| format!("{dev}: {mac} answers for {ip}{}", if routes.iter().any(|(_, gw, _)| gw.to_string() == *ip) { " (gateway)" } else { "" })))
                .description(if gateway {
                    "Another address uses the same hardware address as your gateway. That is what ARP spoofing (a man in the middle on the local network) looks like; some routers do it legitimately with several addresses."
                } else {
                    "Often a device or virtual machine with several addresses. Worth knowing on a network you don't control."
                })
                .verify("ip neigh show")
                .verify("arp -an 2>/dev/null"),
        );
    }
}

fn check_promiscuous(ctx: &ScanCtx, col: &mut Collector) {
    for name in ctx.sys.dir_names("/sys/class/net") {
        if ["veth", "docker", "br", "virbr", "vnet", "tap"].iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        if ctx.sys.exists(format!("{base}/master")) || ctx.sys.exists(format!("{base}/brport")) {
            continue;
        }
        let Ok(flags) = ctx.sys.read_string(format!("{base}/flags")) else { continue };
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        if flags & 0x100 != 0 {
            col.push(
                Finding::new(Severity::Medium, MODULE, "NET-PROMISC", format!("Network card {name} is in promiscuous (listening) mode"))
                    .evidence(format!("{base}/flags = {flags:#x}"))
                    .description("The card passes all traffic it sees to a program. Packet sniffers, virtual machine bridges and some tools need this; a hidden sniffer also does.")
                    .verify(Verify::cmd("ip -d link show").arg(&name))
                    .verify("ss -f link -p 2>/dev/null"),
            );
        }
    }
}
