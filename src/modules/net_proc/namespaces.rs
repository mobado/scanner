//! Sockets of other network namespaces. `/proc/net/tcp` and the others show only the namespace of
//! the process that reads them, so a reverse shell started with `unshare -n` (or inside a container)
//! holds a socket that is in none of the tables the scanner reads. Each other network namespace's
//! tables are read once, through one of its processes (`/proc/PID/net/tcp` …), with a cap on the
//! number of namespaces, on what is read of each and on the module's time.
//!
//! Only the shell rules are applied to these sockets: containers and services with a network of
//! their own (`PrivateNetwork=yes`, Flatpak) run their own servers and clients, which are theirs to
//! judge, not this computer's network.

#[allow(unused_imports)]
use super::*;
use std::collections::BTreeMap;

/// The most other network namespaces whose tables are read.
pub const MOST_NAMESPACES: usize = 256;
/// The most bytes read of one socket table of another namespace.
pub const MOST_TABLE: u64 = 16 * 1024 * 1024;
/// The most sockets taken from one other namespace.
pub const MOST_SOCKETS: usize = 65_536;

/// What was read of the other network namespaces.
#[derive(Default)]
pub struct Elsewhere {
    /// The TCP and UDP sockets, each with the namespace it is in (`net:[4026532…]`).
    pub sockets: Vec<(SocketEntry, String)>,
    /// The inodes of the local (unix) sockets of this namespace and the others that were read.
    pub local: HashSet<u64>,
    /// Whether this namespace's own table of local sockets could be read whole.
    pub local_read: bool,
    /// Other namespaces whose tables were not read (the cap, the time, or they could not be read).
    pub unread: usize,
}

/// The network namespace of a process (`net:[4026531840]`), if it can be read.
fn net_namespace(ctx: &ScanCtx, p: &ProcInfo) -> Option<String> {
    let link = ctx.sys.read_link(format!("{}/ns/net", p.dir()))?;
    p.is_still_there(ctx.sys).then_some(link)
}

/// The inodes in a table of local sockets (`/proc/net/unix`: the seventh column).
fn local_inodes(text: &str) -> impl Iterator<Item = u64> + '_ {
    text.lines().skip(1).filter_map(|l| l.split_whitespace().nth(6)?.parse().ok())
}

/// Reads the tables of every network namespace other than this computer's that a process with a
/// socket is in.
pub fn read_elsewhere(ctx: &ScanCtx, col: &mut Collector) -> Elsewhere {
    let mut out = Elsewhere::default();
    match ctx.sys.read_string_max("/proc/net/unix", LARGE_READ) {
        Ok(text) => {
            out.local.extend(local_inodes(&text));
            out.local_read = true;
        }
        Err(e) => col.note(format!("/proc/net/unix: {e}")),
    }
    // proc-unchecked: pid 1, or the scanner itself
    let host = ctx.sys.read_link("/proc/1/ns/net").or_else(|| ctx.sys.read_link("/proc/self/ns/net"));
    let Some(host) = host else { return out };
    // each other namespace -> the first process with a socket in it
    let mut others: BTreeMap<String, &ProcInfo> = BTreeMap::new();
    for p in ctx.processes.iter().filter(|p| !p.socket_fds.is_empty() && !p.is_kernel_thread()) {
        if let Some(space) = net_namespace(ctx, p).filter(|s| *s != host) {
            others.entry(space).or_insert(p);
        }
    }
    for (done, (space, p)) in others.iter().enumerate() {
        if done >= MOST_NAMESPACES || crate::deadline::passed() {
            out.unread += others.len() - done;
            break;
        }
        let dir = p.dir();
        let mut read_any = false;
        let mut taken = 0;
        for proto in Proto::ALL {
            let name = proto.proc_file().trim_start_matches("/proc/");
            let Ok(text) = ctx.sys.read_string_max(format!("{dir}/{name}"), MOST_TABLE) else { continue };
            read_any = true;
            let (entries, _) = parse_proc_net(&text, proto);
            for s in entries.into_iter().take(MOST_SOCKETS.saturating_sub(taken)) {
                taken += 1;
                out.sockets.push((s, space.clone()));
            }
        }
        if let Ok(text) = ctx.sys.read_string_max(format!("{dir}/net/unix"), MOST_TABLE) {
            out.local.extend(local_inodes(&text));
        }
        // a process that ended meanwhile, or one whose number was taken by another: what was read
        // may be another namespace's, which only means that its sockets are tied to nobody
        if !read_any || !p.is_still_there(ctx.sys) {
            out.unread += 1;
        }
    }
    if out.unread > 0 {
        col.gap(format!(
            "Incomplete: the sockets of {} of {} other network namespaces could not be read",
            out.unread,
            others.len()
        ));
    }
    out
}

/// A shell whose standard input, output and error (fd 0, 1 and 2) are all sockets that are in none
/// of the tables that were read: a reverse shell in a namespace whose tables could not be read, or
/// on a kind of socket the tables do not show. A local socket (as `sshd` gives a command without a
/// terminal) is in the table of local sockets and does not count.
pub fn check_shells_on_unknown_sockets(
    ctx: &ScanCtx,
    known: &HashSet<u64>,
    elsewhere: &Elsewhere,
    reported: &HashSet<(String, u32)>,
    col: &mut Collector,
) {
    // without the table of local sockets, every local socket would look unknown
    if !elsewhere.local_read {
        return;
    }
    for p in ctx.processes {
        if reported.contains(&("NET-REVSHELL".to_string(), p.pid)) || p.is_dead() {
            continue;
        }
        if !p.candidate_names().iter().any(|n| ctx.cfg.is_shell(n)) {
            continue;
        }
        let stdio: Vec<u64> =
            (0..=2).filter_map(|fd| p.socket_fds.iter().find(|(f, _)| *f == fd).map(|(_, ino)| *ino)).collect();
        if stdio.len() < 3 || stdio.iter().any(|ino| known.contains(ino) || elsewhere.local.contains(ino)) {
            continue;
        }
        col.push(
            Finding::new(
                Severity::High,
                MODULE,
                "NET-REVSHELL",
                format!("Possible reverse shell: {} has its standard input and output on a network socket", p.display_name()),
            )
            .pid(p.pid)
            .evidence(format!(
                "PID {} (UID {}) exe={} cmdline=\"{}\"\nfd 0-2 are the sockets {}; their addresses could not be read (another network namespace, or a kind of socket that is not listed)",
                p.pid,
                p.uid,
                p.exe.as_deref().unwrap_or("?"),
                clip(&p.cmdline_str(), 300),
                stdio.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
            ))
            .description("A shell whose standard input and output are a network socket is controlled over the network. The socket is in none of the socket tables that could be read, so where it connects to is not known.")
            .verify_all(proc_verify(p)),
        );
    }
}
