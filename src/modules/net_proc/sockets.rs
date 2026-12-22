//! The kernel's socket tables (`/proc/net/tcp`, `udp`, `raw`, `unix` and their IPv6 forms): parsing
//! them, the addresses in them, and how far each listening address can be reached.

#[allow(unused_imports)]
use super::*;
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

pub(super) fn note_exposure(col: &mut Collector) {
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

/// How much of a process's command line a connection keeps: the report holds one per socket, and
/// a process may have megabytes of arguments and hundreds of sockets.
pub const CONNECTION_CMDLINE: usize = 2048;

/// The command line of each process, as the connections keep it: secrets hidden on the whole text
/// first (a cut must not leave part of one in the clear), then cut to [`CONNECTION_CMDLINE`] with
/// the full length and a digest of the hidden text, so that two long command lines stay apart.
/// Made once per process, however many sockets it has.
#[derive(Default)]
pub struct Cmdlines {
    made: std::collections::HashMap<u32, String>,
}

impl Cmdlines {
    pub fn of(&mut self, p: &ProcInfo) -> String {
        self.made.entry(p.pid).or_insert_with(|| connection_cmdline(p)).clone()
    }
}

/// See [`Cmdlines`].
pub fn connection_cmdline(p: &ProcInfo) -> String {
    let mut text = p.cmdline_str();
    if text.len() <= CONNECTION_CMDLINE {
        return text;
    }
    // hiding secrets in megabytes of arguments takes time: when the module's time is up, only the
    // program's name is kept (its arguments could hold a secret that has not been hidden, so no
    // digest of them either: one could help to guess a weak password)
    if crate::deadline::passed() {
        return format!(
            "{} … [arguments not shown: the time for this check ran out; {} bytes in all]",
            p.display_name(),
            text.len()
        );
    }
    crate::redact::hide_known(&mut text, &crate::redact::spaced_arguments(&p.cmdline));
    crate::redact::hide(&mut text);
    if text.len() <= CONNECTION_CMDLINE {
        return text;
    }
    let digest = crate::finding::fingerprint(&text);
    let mut cut = CONNECTION_CMDLINE;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let all = text.len();
    text.truncate(cut);
    // a hidden value cut in two would no longer read as hidden: the cut goes before it
    if let Some(at) = text.rfind("<hidden>").filter(|at| !text[*at..].contains(' ')) {
        text.truncate(at);
    }
    text.push_str(&format!(" … [cut: {all} bytes in all, sha256 {digest}]"));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_process(secret: &str) -> ProcInfo {
        ProcInfo {
            pid: 7,
            cmdline: vec!["/usr/bin/app".into(), "x".repeat(64 * 1024), format!("--password={secret}")],
            ..ProcInfo::default()
        }
    }

    #[test]
    fn when_the_time_is_up_a_long_command_line_is_not_read_and_shows_no_secret() {
        crate::deadline::set(Some(std::time::Instant::now()));
        let text = connection_cmdline(&long_process("TOPSECRETVALUE"));
        crate::deadline::set(None);
        assert!(!text.contains("TOPSECRET") && !text.contains("xxxx"), "{text}");
        assert!(text.contains("time for this check ran out"), "{text}");
        // a short one is kept as it is: there is nothing to hide or cut
        crate::deadline::set(Some(std::time::Instant::now()));
        let short =
            connection_cmdline(&ProcInfo { cmdline: vec!["/usr/bin/app".into(), "-v".into()], ..ProcInfo::default() });
        crate::deadline::set(None);
        assert_eq!(short, "/usr/bin/app -v");
        // with time left, the long one is hidden and cut as before
        let text = connection_cmdline(&long_process("TOPSECRETVALUE"));
        assert!(!text.contains("TOPSECRET") && text.contains("[cut: "), "{text}");
    }
}
