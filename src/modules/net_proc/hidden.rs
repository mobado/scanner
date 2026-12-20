//! Processes and ports hidden from `/proc`: what `ss` and `ps` see compared with `/proc`, and the
//! scheduler's list of tasks compared with the process folders, looked at several times so that a
//! process that just started or ended is not taken for a hidden one.

#[allow(unused_imports)]
use super::*;
use std::collections::BTreeMap;
/// A listening socket as `ss` and `/proc/net` both show it. With the socket's inode (`ss -e` writes
/// it as `ino:`, and `/proc/net/*` has the same number) the two are matched exactly, so two sockets
/// on one address and port (`SO_REUSEPORT`) are two. Without it, by protocol, local address and
/// port; the address is `None` where it is not compared: for UDP (a socket that connected to a peer
/// meanwhile has another address in `/proc/net`, so only protocol and port count), and for a line
/// of `ss` whose address could not be read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listener {
    /// `tcp` or `udp`.
    pub proto: String,
    pub address: Option<IpAddr>,
    pub port: u16,
    /// The socket's inode, when `ss` gave it.
    pub inode: Option<u64>,
}

impl Listener {
    pub fn new(proto: &str, address: Option<IpAddr>, port: u16) -> Listener {
        Listener { proto: proto.to_string(), address, port, inode: None }
    }

    /// The same, with the socket's inode.
    pub fn with_inode(mut self, inode: u64) -> Listener {
        self.inode = Some(inode);
        self
    }

    /// How it is told: `tcp/8080 on [::]`, or just `udp/53` (and the inode, if known).
    pub fn show(&self) -> String {
        let place = match self.address {
            Some(IpAddr::V6(a)) => format!("{}/{} on [{a}]", self.proto, self.port),
            Some(a) => format!("{}/{} on {a}", self.proto, self.port),
            None => format!("{}/{}", self.proto, self.port),
        };
        match self.inode {
            Some(inode) => format!("{place} (socket {inode})"),
            None => place,
        }
    }
}

/// An address with an IPv4 address inside (`::ffff:1.2.3.4`) is that IPv4 address: `ss` and
/// `/proc/net` write them differently, and mean the same.
fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

pub fn parse_ss_listeners(out: &str) -> BTreeSet<Listener> {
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
        // 0.0.0.0:22, [::]:22, *:80 (the IPv6 wildcard), 127.0.0.53%lo:53, [fe80::1]%eth0:546
        let Some((address, port)) = f[4].rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let address = address.trim_start_matches('[');
        let address = address.split(['%', ']']).next().unwrap_or(address);
        let address = if address == "*" { Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)) } else { address.parse().ok() };
        // UDP is compared by port alone
        let address = if proto == "udp" { None } else { address.map(plain) };
        let mut listener = Listener::new(proto, address, port);
        // `ino:12345` among the words `ss -e` adds after the two addresses
        if let Some(inode) = f[5..].iter().find_map(|w| w.strip_prefix("ino:")?.parse::<u64>().ok()) {
            listener = listener.with_inode(inode);
        }
        set.insert(listener);
    }
    set
}

/// What `ss` lists that /proc/net does not. When `ss` gave the socket's inode, that decides: a
/// socket is hidden if no socket of `/proc/net` has its inode (for TCP only listening ones count),
/// whatever address and port it has. Without an inode, a TCP listener is compared by protocol,
/// family, local address and port (a listener hidden on `[::]:8080` is not covered by a visible one
/// on `0.0.0.0:8080`), and for UDP any line with that port counts, so a socket that connected to a
/// peer meanwhile is not "hidden".
pub fn missing_from_proc(ss: &BTreeSet<Listener>, sockets: &[SocketEntry]) -> BTreeSet<Listener> {
    let known: BTreeSet<Listener> = sockets
        .iter()
        .filter(|s| !s.proto.is_tcp() || s.is_listening())
        .map(|s| {
            let address = s.proto.is_tcp().then(|| plain(s.local.ip()));
            Listener::new(s.proto.family(), address, s.local.port())
        })
        .collect();
    let inodes: BTreeSet<u64> = sockets
        .iter()
        .filter(|s| !s.proto.is_tcp() || s.is_listening())
        .map(|s| s.inode)
        .filter(|inode| *inode != 0)
        .collect();
    ss.iter()
        .filter(|l| match (l.inode, l.address) {
            // exact: the socket itself
            (Some(inode), _) => !inodes.contains(&inode),
            // an address that could not be compared: any listener of that protocol and port covers it
            (None, None) => !known.iter().any(|k| k.proto == l.proto && k.port == l.port),
            (None, Some(_)) => !known.iter().any(|k| k.proto == l.proto && k.port == l.port && k.address == l.address),
        })
        .cloned()
        .collect()
}

/// How many consecutive comparisons a listener must be missing from /proc/net before it is reported.
const SS_LOOKS: usize = 3;

/// Compare up to [`SS_LOOKS`] times, `pause` apart. Each `look` returns the listeners `ss` shows that
/// /proc/net lacks at that moment. Returns the listeners missing every time, and how many others
/// were missing only some of the time (sockets opening and closing). `None` if a comparison failed.
pub fn stays_hidden<T: Ord + Clone>(
    pause: Duration,
    mut look: impl FnMut() -> Option<BTreeSet<T>>,
) -> Option<(BTreeSet<T>, usize)> {
    let mut hidden = look()?;
    let first = hidden.len();
    for _ in 1..SS_LOOKS {
        if hidden.is_empty() {
            break;
        }
        std::thread::sleep(pause);
        let again = look()?;
        hidden.retain(|listener| again.contains(listener));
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

pub(super) fn check_ss_consistency(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let ss = match crate::external_tools::find_binary("ss") {
        Some(p) => p,
        None => {
            col.gap("ss is missing – the comparison between ss and /proc/net was skipped");
            return;
        }
    };
    let mut error = None;
    // /proc/net is read just before and just after ss, so both see the same moment
    let result = stays_hidden(Duration::from_secs(2), || {
        let look = || -> Result<BTreeSet<Listener>> {
            let mut sockets = sockets_now(ctx)?;
            let out = crate::external_tools::run_capture(&ss, &["-H", "-l", "-n", "-t", "-u", "-e"], 20)?;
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
    for listener in &hidden {
        let (proto, port) = (listener.proto.as_str(), listener.port);
        let shown = listener.show();
        col.push(
            Finding::new(Severity::High, MODULE, "NET-SS-MISMATCH", format!("Port {shown} is visible in ss but not in /proc/net"))
                .evidence(format!("ss (netlink) showed a listening {proto} socket on {shown} in {SS_LOOKS} comparisons in a row, each time missing from /proc/net/{proto}* (the same protocol, family, address and port)"))
                .about([shown.clone()])
                .description("ss reads through netlink while /proc/net is read as a file. A rootkit that filters /proc can hide ports that are still visible through netlink. Sockets that only live for a moment are ruled out by comparing several times.")
                .verify(Verify::cmd("ss -tulpne").pipe(Verify::cmd("grep").arg(format!(":{port} "))))
                .verify(Verify::cmd("grep -i").arg(format!(":{port:04X} ")).arg(format!("/proc/net/{proto}")).arg(format!("/proc/net/{proto}6"))),
        );
    }
}

/// An established TCP connection as `ss -e` shows it: its socket inode and both ends as written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Established {
    pub inode: u64,
    pub local: String,
    pub peer: String,
}

/// The established connections in the output of `ss -H -n -t -e -a`. A line has its state word
/// (`ESTAB`) first, or after the protocol column when that is shown; the local and the peer address
/// are the third and fourth words after it. A line without the socket's inode is left out: it
/// cannot be matched exactly.
pub fn parse_ss_established(out: &str) -> BTreeSet<Established> {
    let mut set = BTreeSet::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = f.iter().take(2).position(|w| w.starts_with("ESTAB")) else { continue };
        let (Some(local), Some(peer)) = (f.get(at + 3), f.get(at + 4)) else { continue };
        let Some(inode) = f.iter().skip(at + 5).find_map(|w| w.strip_prefix("ino:")?.parse::<u64>().ok()) else {
            continue;
        };
        if inode != 0 {
            set.insert(Established { inode, local: local.to_string(), peer: peer.to_string() });
        }
    }
    set
}

/// What `ss` shows as established that no TCP socket of `/proc/net/tcp*` has the inode of.
pub fn connections_missing_from_proc(ss: &BTreeSet<Established>, sockets: &[SocketEntry]) -> BTreeSet<Established> {
    let inodes: BTreeSet<u64> = sockets.iter().filter(|s| s.proto.is_tcp()).map(|s| s.inode).collect();
    ss.iter().filter(|c| !inodes.contains(&c.inode)).cloned().collect()
}

/// A connection that `ss` (netlink) shows and `/proc/net/tcp` does not, in three looks in a row: a
/// rootkit that hides a connection from the files hides it from `netstat` and from this scan's own
/// list, but often not from netlink.
pub(super) fn check_ss_connections(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(ss) = crate::external_tools::find_binary("ss") else { return };
    let mut error = None;
    let result = stays_hidden(Duration::from_secs(2), || {
        let look = || -> Result<BTreeSet<Established>> {
            let mut sockets = sockets_now(ctx)?;
            let out = crate::external_tools::run_capture(&ss, &["-H", "-n", "-t", "-e", "-a"], 20)?;
            if out.status != Some(0) {
                return Err(ScanError::Tool { tool: "ss".into(), msg: out.reason() });
            }
            sockets.extend(sockets_now(ctx)?);
            Ok(connections_missing_from_proc(&parse_ss_established(&out.stdout), &sockets))
        };
        look().map_err(|e| error = Some(e.to_string())).ok()
    });
    let Some((hidden, passing)) = result else {
        col.note(format!(
            "The comparison of connections between ss and /proc/net could not be made: {}",
            error.unwrap_or_default()
        ));
        return;
    };
    if passing > 0 {
        col.note(format!("{passing} connection(s) differed between ss and /proc/net only for a moment – not reported"));
    }
    for c in &hidden {
        let shown = format!("{} -> {}", c.local, c.peer);
        col.push(
            Finding::new(Severity::High, MODULE, "NET-HIDDEN-CONN", format!("Connection {shown} is visible in ss but not in /proc/net"))
                .evidence(format!("ss (netlink) showed the established TCP connection {shown} (socket {}) in {SS_LOOKS} comparisons in a row, each time with no such socket in /proc/net/tcp or tcp6", c.inode))
                .about([format!("tcp connection {shown}")])
                .description("ss reads through netlink while /proc/net is read as a file. A rootkit that filters /proc/net/tcp hides its connections from netstat and from tools that read the file, but often not from netlink. Connections that only live for a moment are ruled out by comparing several times.")
                .verify(Verify::cmd("ss -tpne").pipe(Verify::cmd("grep").arg(c.peer.clone())))
                .verify(Verify::cmd("grep -c .").arg("/proc/net/tcp").arg("/proc/net/tcp6")),
        );
    }
}

/// The words of a line with where each begins and ends (byte offsets): `(start, end, word)`.
fn words_at(line: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, b) in line.bytes().enumerate() {
        match (b == b' ' || b == b'\t', start) {
            (false, None) => start = Some(i),
            (true, Some(s)) => {
                out.push((s, i, &line[s..i]));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push((s, line.len(), &line[s..]));
    }
    out
}

/// The tasks of /proc/sched_debug or /sys/kernel/debug/sched/debug, as `Ok`, or why the table was not
/// understood, as `Err`.
///
/// Under each "runnable tasks:" there is a table with a header line (` S  task  PID  tree-key ...`, or
/// `vruntime`, `weight` and more columns on newer kernels). The kernel prints the PID right-aligned
/// under the header's `PID`, so the PID of a row is the whole number that ends there (a PID with more
/// digits than the column has ends a little to the right of it), whatever columns come before or after
/// and however many words the task's name has. Not the first number that is followed by a decimal
/// number: on a kernel with a `weight` column that is the weight (1048576, the default), and every
/// task then looked hidden. A table that has no header with `PID`, or of whose rows a tenth or more do
/// not have a PID where the header says, is not understood.
pub fn parse_sched_table(content: &str) -> std::result::Result<BTreeSet<u32>, String> {
    let mut pids = BTreeSet::new();
    let (mut in_tasks, mut seen_table) = (false, false);
    let mut pid_end: Option<usize> = None;
    let (mut understood, mut not) = (0usize, 0usize);
    for line in content.lines() {
        if line.starts_with("cpu#") {
            in_tasks = false;
            pid_end = None;
            continue;
        }
        if line.contains("runnable tasks:") {
            in_tasks = true;
            seen_table = true;
            pid_end = None;
            continue;
        }
        let words = words_at(line);
        if !in_tasks || words.is_empty() || line.trim_start().starts_with('-') {
            continue;
        }
        if pid_end.is_none() {
            // the header line of the table: the state column, `task` and `PID`
            if words.iter().any(|w| w.2 == "task") {
                pid_end = words.iter().find(|w| w.2 == "PID").map(|w| w.1);
                if pid_end.is_none() {
                    return Err("the header of the table of tasks has no PID column".into());
                }
            }
            continue;
        }
        let Some(end) = pid_end else { continue };
        // the number that ends under `PID`, or a little to the right of it when it has more digits
        let found = words
            .iter()
            .filter(|(_, e, w)| (end..=end + 3).contains(e) && w.bytes().all(|b| b.is_ascii_digit()))
            .find_map(|(_, _, w)| w.parse::<u32>().ok());
        match found {
            Some(pid) => {
                pids.insert(pid);
                understood += 1;
            }
            None => not += 1,
        }
    }
    if !seen_table {
        return Err("there is no table of runnable tasks".into());
    }
    if pid_end.is_none() && understood == 0 {
        return Err("no header of the table of tasks was found".into());
    }
    if understood == 0 || not * 10 >= understood + not {
        return Err(format!(
            "{not} of {} rows of the table of tasks do not have a PID where the header says",
            understood + not
        ));
    }
    Ok(pids)
}

/// [`parse_sched_table`] for those who do not need to know why a table was not understood: no tasks then.
pub fn parse_sched_debug(content: &str) -> BTreeSet<u32> {
    parse_sched_table(content).unwrap_or_default()
}

fn is_thread_of_other(ctx: &ScanCtx, pid: u32) -> Option<bool> {
    // proc-unchecked: a pid from the scheduler's list, to see whether /proc shows it: not a listed process
    let st = ctx.sys.read_string(format!("/proc/{pid}/status")).ok()?;
    let tgid: u32 = crate::procinfo::status_field(&st, "Tgid")?.parse().ok()?;
    Some(tgid != pid)
}

pub(super) fn check_hidden_processes(ctx: &ScanCtx, col: &mut Collector) {
    let visible: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let sched_sources = ["/proc/sched_debug", "/sys/kernel/debug/sched/debug"];
    let mut sched_pids: Option<BTreeSet<u32>> = None;
    let mut used = "";
    let mut not_understood: Vec<String> = Vec::new();
    for src in sched_sources {
        if let Ok(text) = ctx.sys.read_string(src) {
            match parse_sched_table(&text) {
                Ok(p) if !p.is_empty() => {
                    sched_pids = Some(p);
                    used = src;
                    break;
                }
                Ok(_) => {}
                Err(why) => not_understood.push(format!("{src}: {why}")),
            }
        }
    }

    // pid -> how it was found: in the scheduler's list (true), or by looking at /proc/<pid>/status (false)
    let mut hidden: BTreeMap<u32, bool> = BTreeMap::new();
    match &sched_pids {
        Some(sp) => {
            for pid in sp {
                if *pid == 0 || visible.contains(pid) {
                    continue;
                }
                match is_thread_of_other(ctx, *pid) {
                    Some(true) => continue, // thread – not in the listing but normal
                    _ => {
                        hidden.insert(*pid, true);
                    }
                }
            }
            // on a live system, confirm once more so short-lived processes do not raise an alarm
            if ctx.sys.is_live() && !hidden.is_empty() {
                let again: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
                let sched_again = ctx.sys.read_string(used).map(|t| parse_sched_debug(&t)).unwrap_or_default();
                hidden.retain(|p, _| !again.contains(p) && sched_again.contains(p));
            }
        }
        None if !not_understood.is_empty() => col.gap_outside_baseline(format!(
            "the scheduler's list of tasks was not understood ({}), so the comparison with /proc was skipped; nothing is reported from it",
            not_understood.join("; ")
        )),
        None => col.gap_outside_baseline("/proc/sched_debug and /sys/kernel/debug/sched/debug could not be read (needs root and debugfs) – the scheduler comparison was skipped"),
    }
    // far more tasks missing from /proc than any hiding does is a table that was misread, or a /proc that
    // could not be listed: not hundreds of findings, but a note that the comparison cannot be trusted
    if let Some(sp) = &sched_pids {
        let from_scheduler = hidden.values().filter(|from| **from).count();
        if from_scheduler >= 20 && from_scheduler * 5 >= sp.len() {
            hidden.retain(|_, from| !*from);
            col.gap_outside_baseline(format!(
                "{from_scheduler} of the scheduler's {} tasks are missing from /proc, which is too many to be hidden processes: the list was probably misread, so none of them is reported",
                sp.len()
            ));
        }
    }

    if ctx.deep_pid_scan {
        let max: u32 = ctx
            .sys
            .read_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(4_194_304)
            .min(4_194_304);
        let skip: BTreeSet<u32> = hidden.keys().copied().collect();
        let list = || crate::procinfo::list_pids(ctx.sys).into_iter().collect::<HashSet<u32>>();
        for pid in find_hidden_deep(ctx, &visible, &skip, max, &list, &|_| {}) {
            hidden.insert(pid, false);
        }
    }

    for (pid, from_scheduler) in hidden {
        let info = crate::procinfo::read_proc(ctx.sys, pid);
        let evidence = match (&info, from_scheduler) {
            // proc-unchecked: text for the person, not a read
            (Some(p), _) => format!("PID {pid} can be read directly (/proc/{pid}/status) but is missing from the /proc directory\nexe={} cmdline=\"{}\"", p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300)),
            (None, true) => format!("PID {pid} is in the scheduler ({used}) but not in /proc"),
            // seen by looking at its status file, which a rootkit can leave out of the listing
            // proc-unchecked: text for the person, not a read
            (None, false) => format!("PID {pid} answered at /proc/{pid}/status and is missing from the /proc directory, but it could not be read in full"),
        };
        // High when /proc answers for the number itself (a second source: the process is there and only
        // left out of the listing); Medium when only the scheduler's list says that it exists, since that
        // list is read from text, and a number that /proc has nothing about at all is also what a
        // task that has ended since looks like
        let severity = if info.is_some() || !from_scheduler { Severity::High } else { Severity::Medium };
        col.push(
            Finding::new(severity, MODULE, "NET-HIDDEN-PID", format!("Hidden process: PID {pid}"))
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

/// The deep check: every pid up to `max` that is not in `visible` or `skip`, looked at on its own.
/// A pid counts as hidden only if it answers at `/proc/<pid>/status` and is not a thread of another
/// process, is still missing from the listing when `list` is asked again, and still answers, as the
/// same process (the same start time), at the end: a process that began and ended during the check,
/// or whose number another process took, is not reported. Every number is looked up
/// as a path, on purpose: a prefilter by `kill(pid, 0)` would save about eight seconds but would let a
/// rootkit that hides a process from both the listing and `kill` pass the check
/// (docs/module-map.md, "Known ways around the checks").
/// `between(pid)` is called between the first look and the new listing (a hook for tests).
pub fn find_hidden_deep(
    ctx: &ScanCtx,
    visible: &HashSet<u32>,
    skip: &BTreeSet<u32>,
    max: u32,
    list: &dyn Fn() -> HashSet<u32>,
    between: &dyn Fn(u32),
) -> BTreeSet<u32> {
    let started = |pid: u32| {
        // proc-unchecked: a pid that /proc may not list, to see whether the kernel has it: not a listed process
        ctx.sys.read_string(format!("/proc/{pid}/stat")).ok().and_then(|stat| crate::procinfo::start_ticks_of(&stat))
    };
    let mut found = BTreeSet::new();
    for pid in 1..=max {
        if visible.contains(&pid) || skip.contains(&pid) {
            continue;
        }
        // proc-unchecked: a pid from the scheduler's list, to see whether /proc shows it: not a listed process
        if !(ctx.sys.exists(format!("/proc/{pid}/status")) && is_thread_of_other(ctx, pid) == Some(false)) {
            continue;
        }
        let first = started(pid);
        between(pid);
        if list().contains(&pid) {
            continue;
        }
        // still there, and still the same process
        // proc-unchecked: the same pid looked at again, with its start time compared just after
        let still = ctx.sys.exists(format!("/proc/{pid}/status")) && is_thread_of_other(ctx, pid) == Some(false);
        if still && started(pid) == first {
            found.insert(pid);
        }
    }
    found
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

pub(super) fn check_ps_view(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(ps) = crate::external_tools::find_binary("ps") else { return };
    let before: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let out = match crate::external_tools::run_capture(&ps, &["-e", "-o", "pid="], 30) {
        Ok(out) if out.status == Some(0) && !out.cut && !out.timed_out => out,
        Ok(out) => {
            col.gap(format!(
                "{MODULE}: ps failed ({}) – its list of processes was not compared with /proc",
                out.reason()
            ));
            return;
        }
        Err(e) => {
            col.gap(format!("{MODULE}: ps could not run ({e}) – its list of processes was not compared with /proc"));
            return;
        }
    };
    let listed: HashSet<u32> = out.stdout.lines().filter_map(|l| l.trim().parse().ok()).collect();
    let after: HashSet<u32> = crate::procinfo::list_pids(ctx.sys).into_iter().collect();
    let (from_ps, mut from_proc) = ps_differences(&before, &listed, &after);
    // short-lived processes (such as ps itself) have exited by now
    // proc-unchecked: a pid from the scheduler's list, to see whether /proc shows it: not a listed process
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
