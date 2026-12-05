//! Processes and ports hidden from `/proc`: what `ss` and `ps` see compared with `/proc`, and the
//! scheduler's list of tasks compared with the process folders, looked at several times so that a
//! process that just started or ended is not taken for a hidden one.

#[allow(unused_imports)]
use super::*;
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

pub(super) fn check_ss_consistency(ctx: &ScanCtx, col: &mut Collector) {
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

pub(super) fn check_hidden_processes(ctx: &ScanCtx, col: &mut Collector) {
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

pub(super) fn check_ps_view(ctx: &ScanCtx, col: &mut Collector) {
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
