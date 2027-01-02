//! proc_audit: running processes and suspicious program locations.

use super::common::{clip, is_appimage_mount, risky_home_place};
use super::{Collector, ScanCtx};
use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::mapped::in_writable_place;
use crate::procinfo::ProcInfo;
use crate::programs::{self, Facts};
use crate::verify::Verify;
use std::collections::BTreeMap;

pub const MODULE: &str = "proc_audit";

fn evidence(p: &ProcInfo) -> String {
    format!(
        "PID {} PPID {} UID {} exe={} cwd={}\ncmdline=\"{}\"",
        p.pid,
        p.ppid,
        p.uid,
        p.exe.as_deref().unwrap_or("?"),
        p.cwd.as_deref().unwrap_or("?"),
        clip(&p.cmdline_str(), 300)
    )
}

fn verify(p: &ProcInfo) -> Vec<Verify> {
    vec![
        Verify::cmd("ls -l").arg(format!("/proc/{}/exe", p.pid)).arg(format!("/proc/{}/cwd", p.pid)),
        Verify::cmd("tr '\\0' ' ' <").arg(format!("/proc/{}/cmdline", p.pid)).then(Verify::cmd("echo")),
        Verify::cmd("cat")
            // proc-unchecked: a command shown to the person, not a read
            .arg(format!("/proc/{}/maps", p.pid))
            .pipe(Verify::cmd("awk '{print $6}'"))
            .pipe(Verify::cmd("sort -u")),
        Verify::cmd("pstree -asp").arg(p.pid),
        Verify::cmd("sha256sum").arg(format!("/proc/{}/exe", p.pid)),
    ]
}

const STANDARD_PREFIXES: [&str; 8] =
    ["/usr/", "/opt/", "/snap/", "/lib/", "/bin/", "/sbin/", "/nix/", "/var/lib/flatpak/"];

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let cfg = ctx.cfg;
    col.inventory.process_count = ctx.processes.len();
    let first_finding = col.findings.len();
    let uptime: Option<f64> =
        ctx.sys.read_string("/proc/uptime").ok().and_then(|t| t.split_whitespace().next().and_then(|v| v.parse().ok()));
    // library path entry -> processes that use it
    let mut library_paths: BTreeMap<String, Vec<&ProcInfo>> = BTreeMap::new();
    // program file (with "(deleted)") -> processes, for files in places users can write to
    let mut writable: BTreeMap<&str, Vec<&ProcInfo>> = BTreeMap::new();

    for p in ctx.processes {
        if crate::deadline::passed() {
            break;
        }
        if p.is_kernel_thread() || p.is_dead() || crate::procinfo::is_own_process(ctx.sys, p) {
            continue;
        }
        if p.live_thread.is_some() {
            col.push(main_thread_gone(ctx, p));
        }
        if p.program_changing {
            col.push(program_changing(ctx, p));
            continue;
        }

        if audit_process(ctx, col, p, uptime, &mut library_paths, &mut writable).is_none() {
            continue;
        }
        audit_preload(ctx, col, p);
        audit_place(ctx, col, p);
    }
    check_writable_programs(ctx, col, &writable);
    audit_odd_places(ctx, col);
    audit_command_code(ctx, col, uptime);
    cut_command_lines(ctx, col);
    super::procwatch::check_tracing(ctx, col);
    super::procwatch::check_mounts(ctx, col);
    super::procwatch::check_app_spawns(ctx, col);
    super::secrets::check_processes(ctx, col);
    super::sandboxes::check_io_uring(ctx, col);
    super::sandboxes::check_namespaces(ctx, col);
    super::sandboxes::check_fake_programs(ctx, col);
    super::persistence::keys::check_loaded(ctx, col);
    super::procrights::check(ctx, col);
    super::wallet::check_owners(ctx, col);
    super::wallet::watch(ctx, col);
    for (dir, users) in library_paths {
        let temp = cfg.is_temp_path(&dir);
        let list: Vec<String> = users.iter().take(8).map(|p| format!("PID {} {}", p.pid, p.display_name())).collect();
        col.push(
            Finding::new(if temp { Severity::High } else { Severity::Low }, MODULE, "PROC-LD-LIBRARY-PATH", format!("LD_LIBRARY_PATH points to {}: {dir}", if temp { "a temporary folder" } else { "a relative folder" }))
                .evidence(format!("LD_LIBRARY_PATH contains {dir}\n{} process(es): {}", users.len(), list.join(", ")))
                .about(users.iter().map(|p| format!("{} loads libraries from {dir}", p.subject(ctx))))
                .description("LD_LIBRARY_PATH makes programs load libraries from this folder first. In a folder where others can write, a malicious library is loaded instead of the real one.")
                .verify(Verify::cmd("tr '\\0' '\\n' <").arg(format!("/proc/{}/environ", users.first().map(|p| p.pid).unwrap_or(1))).pipe(Verify::cmd("grep LD_LIBRARY_PATH")))
                .verify(Verify::cmd("ls -la").arg(&dir)),
        );
    }
    one_for_each_program(col, first_finding);
    group_restart_needed(col, first_finding);
}

/// Rules about a program: one finding, however many processes run it.
const ABOUT_PROGRAMS: [&str; 3] = ["PROC-ROOT-ODD-PATH", "PROC-TMP-EXE", "PROC-DELETED"];

/// Merge findings of those rules about the same program into one, naming every process.
fn one_for_each_program(col: &mut Collector, from: usize) {
    let tail: Vec<Finding> = col.findings.split_off(from);
    // where each (rule, title) went, and how many processes it covers
    let mut known: BTreeMap<(String, String), (usize, Vec<String>)> = BTreeMap::new();
    for f in tail {
        if !ABOUT_PROGRAMS.contains(&f.rule.as_str()) {
            col.findings.push(f);
            continue;
        }
        let pid =
            f.evidence.strip_prefix("PID ").and_then(|rest| rest.split_whitespace().next()).unwrap_or("?").to_string();
        match known.get_mut(&(f.rule.clone(), f.title.clone())) {
            Some((at, pids)) => {
                let kept = &mut col.findings[*at];
                kept.severity = kept.severity.max(f.severity);
                kept.add_subjects(&f.subjects);
                pids.push(pid);
            }
            None => {
                known.insert((f.rule.clone(), f.title.clone()), (col.findings.len(), vec![pid]));
                col.findings.push(f);
            }
        }
    }
    for (at, pids) in known.into_values().filter(|(_, pids)| pids.len() > 1) {
        let others: Vec<&str> = pids.iter().skip(1).take(20).map(String::as_str).collect();
        col.findings[at].evidence.push_str(&format!(
            "\n{} processes run it, also PID {}",
            pids.len(),
            others.join(", ")
        ));
    }
}

/// Where a program of no package does not belong: (the place, in words). The system's settings,
/// the kernel's devices, the run-time folder, a web server's folders, and a hidden folder or file
/// outside the home folders. Temporary folders have their own rule (PROC-TMP-EXE); /opt and
/// /usr/local are where programs installed by hand go.
fn odd_place(exe: &str, cfg: &Config) -> Option<&'static str> {
    if cfg.is_temp_path(exe) || ["/home/", "/root/", "/opt/", "/usr/local/"].iter().any(|d| exe.starts_with(d)) {
        return None;
    }
    if exe.starts_with("/etc/") {
        Some("the system's settings (/etc)")
    } else if exe.starts_with("/dev/") {
        Some("the folder of the kernel's devices (/dev)")
    } else if exe.starts_with("/run/") {
        Some("the run-time folder (/run)")
    } else if ["/var/www/", "/srv/www/", "/srv/http/", "/usr/share/nginx/"].iter().any(|d| exe.starts_with(d)) {
        Some("a web server's folder")
    } else if exe.split('/').any(|part| part.starts_with('.') && part.len() > 1 && part != "..") {
        Some("a hidden folder or file outside the home folders")
    } else {
        None
    }
}

/// Can the account `uid` write the program or the folder it is in?
fn account_can_write(ctx: &ScanCtx, uid: u32, exe: &str) -> bool {
    let gid = ctx.accounts.iter().find(|a| a.uid == uid).map(|a| a.gid);
    let writes = |path: &str| {
        ctx.sys.metadata(path).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            // an owner can always give itself the right to write
            m.uid() == uid
                || (Some(m.gid()) == gid && crate::perms::group_write(m.mode()))
                || crate::perms::others_write(m.mode())
        })
    };
    let folder = exe.rsplit_once('/').map_or("/", |(folder, _)| if folder.is_empty() { "/" } else { folder });
    writes(exe) || writes(folder)
}

/// The rule of [`audit_odd_places`].
pub(crate) const ODD_PLACE: &str = "PROC-ODD-PLACE";

/// Is the path a process shows as its program the host's? Always outside a mount namespace of its
/// own. Inside one: when the file that runs is the host's file at that path (the same device and
/// inode, as [`crate::mounts::examine`] compares them), or, when that cannot be compared (the file
/// was deleted, or is on another disk), when root made the namespace for a systemd service of the
/// system (its control group is `/system.slice/<name>.service`), which sees the host's files apart
/// from what it was given of its own (`PrivateTmp=`, `ProtectSystem=`). A namespace made in a user
/// namespace (Flatpak, rootless containers) and the namespaces of containers and snaps
/// ([`crate::exceptions::CONTAINER_CGROUP_MARKS`]) are left out: their paths are their own.
fn paths_are_the_hosts(ctx: &ScanCtx, p: &ProcInfo) -> bool {
    let Some(m) = &p.mounts else { return true };
    if m.user_made || m.system_flatpak || m.own_flatpak {
        return false;
    }
    if m.claimed.is_none() && m.installed_here {
        return true;
    }
    p.read_file(ctx.sys, "cgroup").is_some_and(|text| system_service_group(&text))
}

/// Is this `/proc/<pid>/cgroup` the group of a service of the system's systemd, outside any
/// container?
fn system_service_group(text: &str) -> bool {
    let mut paths = text.lines().filter_map(|line| line.splitn(3, ':').nth(2));
    let Some(path) = paths.next().filter(|_| paths.next().is_none()) else { return false };
    let mut parts = path.trim_start_matches('/').split('/');
    parts.next() == Some("system.slice")
        && parts.next().is_some_and(|unit| unit.ends_with(".service") && unit.len() > ".service".len())
        && !crate::exceptions::CONTAINER_CGROUP_MARKS.iter().any(|mark| path.contains(mark))
}

/// A program of no package that runs from a place where programs do not belong ([`odd_place`]), or
/// that a system account (not root, below uid 1000) runs from a place it can write to itself:
/// Medium here, and High when it is connected, or trying to connect, to the internet. A hacked web
/// server looks like this: `/var/www/html/a`, run by www-data, talking to its owner on port 443.
/// The connections are net_proc's, which runs in a process of its own: the linking step after the
/// modules raises the finding ([`crate::modules::correlate::raise_online_odd_places`]).
/// A process in a mount namespace of its own is judged when its paths are the host's
/// ([`paths_are_the_hosts`]): a web server with `PrivateTmp=` is still the host's web server.
fn audit_odd_places(ctx: &ScanCtx, col: &mut Collector) {
    let mut candidates: Vec<(&ProcInfo, &str, String)> = Vec::new();
    for p in ctx.processes {
        if p.is_kernel_thread()
            || p.is_dead()
            || !paths_are_the_hosts(ctx, p)
            || crate::procinfo::is_own_process(ctx.sys, p)
        {
            continue;
        }
        let Some(exe) = p.exe_path().map(|e| e.trim_end_matches(" (deleted)")).filter(|e| e.starts_with('/')) else {
            continue;
        };
        let place = match odd_place(exe, ctx.cfg) {
            Some(place) => place.to_string(),
            None if (1..1000).contains(&p.uid)
                && !ctx.cfg.is_temp_path(exe)
                && !["/home/", "/root/", "/snap/", "/nix/", "/var/lib/flatpak/"].iter().any(|d| exe.starts_with(d))
                && account_can_write(ctx, p.uid, exe) =>
            {
                format!(
                    "a place that its own account ({}) can write to",
                    crate::procinfo::user_name(&ctx.accounts, p.uid)
                )
            }
            None => continue,
        };
        candidates.push((p, exe, place));
    }
    if candidates.is_empty() {
        return;
    }
    let paths: Vec<String> = candidates.iter().map(|(_, exe, _)| exe.to_string()).collect();
    let unowned = super::correlate::unpackaged(ctx, &paths);
    for (p, exe, place) in candidates {
        if !unowned.contains(exe) {
            continue;
        }
        col.push(
            Finding::new(Severity::Medium, MODULE, ODD_PLACE, format!("A program of no package runs from {place}: {exe}"))
                .pid(p.pid)
                .evidence(format!("{}
no package installed {exe}; it runs from {place}", evidence(p)))
                .about([p.subject(ctx)])
                .description("Programs live in /usr, /opt and /usr/local, or in a person's home folder. This one belongs to no package and runs from where no program belongs: from the system's settings, a device folder, the run-time folder, a web server's folder, a hidden folder, or a place that the system account running it can change itself. A web server that has been broken into looks like this: a program dropped in its own folder that calls home.")
                .verify_all(verify(p))
                .verify(Verify::cmd("dpkg -S").arg(exe)),
        );
    }
}

/// How long a process must have run before the code on its command line is judged: an
/// installation that pipes a download into a shell is over by then, a backdoor's loop is not.
const CODE_RUNS_FOR: f64 = 5.0;

/// The code on the command line of a running shell or interpreter (`sh -c 'while :; do curl … | sh;
/// done'`, `python3 -c 'import socket,pty …'`), judged as a cron line is; only High and Critical
/// are reported. The program must be its package's own file, so that the name says what runs the
/// code, and the process must still be there, as the same process, when it has run for
/// [`CODE_RUNS_FOR`] seconds. The command line is what the process says of itself: the finding's
/// subject is marked as a claim, so it can raise a verdict but approving it never hides it.
fn audit_command_code(ctx: &ScanCtx, col: &mut Collector, uptime: Option<f64>) {
    let Some(uptime) = uptime else { return };
    let started = |p: &ProcInfo| {
        let stat = p.read_file(ctx.sys, "stat")?;
        crate::procinfo::start_ticks_of(&stat)
    };
    let mut candidates = Vec::new();
    for p in ctx.processes {
        if p.is_kernel_thread() || p.is_dead() || p.forged() {
            continue;
        }
        let Some(exe) = p.exe_path().filter(|e| !p.exe_deleted() && e.starts_with('/')) else { continue };
        // a command line too long to keep whole is judged by the part that was kept (without the
        // last argument, which says what was cut): padding after the code hides nothing
        let kept = if p.cmdline_cut.is_some() { p.cmdline.len().saturating_sub(1) } else { p.cmdline.len() };
        let Some(args) = p.cmdline.get(1..kept) else { continue };
        if !super::common::command_line_code(crate::procinfo::basename(exe), args) {
            continue;
        }
        let line: Vec<String> = p.cmdline[..kept].iter().map(|a| super::common::shq(a)).collect();
        // a person's own process points into their home folder, as their own files do
        let judged = if p.uid >= 1000 && p.uid != 65534 {
            super::common::analyze_user_command(&line.join(" "), ctx.cfg)
        } else {
            super::common::analyze_command(&line.join(" "), ctx.cfg)
        };
        let issues: Vec<_> = judged.into_iter().filter(|i| i.severity >= Severity::High).collect();
        if issues.is_empty() || !super::correlate::unpackaged(ctx, &[exe.to_string()]).is_empty() {
            continue;
        }
        candidates.push((p, issues));
    }
    if candidates.is_empty() {
        return;
    }
    let age = |p: &ProcInfo, now: f64| p.start_ticks.map(|t| now - t as f64 / 100.0);
    // on the running system, wait (once, a few seconds at most) for the youngest to be old enough
    if ctx.sys.is_live() {
        let youngest = candidates.iter().filter_map(|(p, _)| age(p, uptime)).fold(f64::MAX, f64::min);
        if youngest < CODE_RUNS_FOR {
            std::thread::sleep(std::time::Duration::from_secs_f64(
                (CODE_RUNS_FOR - youngest.max(0.0)).min(CODE_RUNS_FOR),
            ));
        }
    }
    let now = if ctx.sys.is_live() {
        ctx.sys
            .read_string("/proc/uptime")
            .ok()
            .and_then(|t| t.split_whitespace().next()?.parse().ok())
            .unwrap_or(uptime)
    } else {
        uptime
    };
    for (p, issues) in candidates {
        // still there, as the same process, and old enough
        if started(p).is_none() || started(p) != p.start_ticks || age(p, now).is_none_or(|a| a < CODE_RUNS_FOR) {
            continue;
        }
        let severity = super::common::max_severity(&issues).unwrap_or(Severity::High);
        let why = super::common::reasons(&issues);
        let cut = p.cmdline_cut.as_ref().map_or(String::new(), |cut| {
            format!(
                "\nthe command line was cut ({} arguments, {} bytes in all): the part that was read is judged",
                cut.arguments, cut.bytes
            )
        });
        col.push(
            Finding::new(severity, MODULE, "PROC-CMDLINE-CODE", format!("A running {} was given code that looks like a backdoor: {}", crate::procinfo::basename(p.exe_path().unwrap_or("?")), p.display_name()))
                .pid(p.pid)
                .evidence(format!("{}
{why}{cut}", evidence(p)))
                .about([format!("{} {}: runs code: {why}]", p.subject(ctx), crate::procinfo::CLAIM)])
                .description("A shell or an interpreter of the system was started with its code on the command line, and that code does what a backdoor does (a download run by a shell, a reverse shell), as a cron job or a unit would be judged. The process has kept running. The command line is what the process says of itself, so it can be made up; it is still worth a look at what started it.")
                .verify_all(verify(p)),
        );
    }
}

/// The processes whose command lines were too long to keep whole (see `procinfo::limit_cmdline`):
/// one finding names them all.
fn cut_command_lines(ctx: &ScanCtx, col: &mut Collector) {
    let cut: Vec<&ProcInfo> = ctx.processes.iter().filter(|p| p.cmdline_cut.is_some()).collect();
    let Some(first) = cut.first() else { return };
    let lines: Vec<String> = cut
        .iter()
        .take(20)
        .filter_map(|p| {
            let c = p.cmdline_cut.as_ref()?;
            Some(format!(
                "PID {} {} (user {}): {} arguments, {} bytes, sha256 {}",
                p.pid,
                p.display_name(),
                crate::procinfo::user_name(&ctx.accounts, p.uid),
                c.arguments,
                c.bytes,
                c.digest
            ))
        })
        .collect();
    let more = if cut.len() > lines.len() {
        format!(
            "
… and {} more",
            cut.len() - lines.len()
        )
    } else {
        String::new()
    };
    col.push(
        Finding::new(
            Severity::Low,
            MODULE,
            "PROC-CMDLINE-CUT",
            format!("{} process(es) have command lines too long to keep whole", cut.len()),
        )
        .evidence(format!("{}{more}\nThe rest of each command line was not judged.", lines.join("\n")))
        .about(cut.iter().map(|p| format!("{} has a very long command line", p.subject(ctx))))
        .description(format!(
            "A command line is kept up to {} KiB and {} arguments (and all of them together up to {} MiB); these were longer, so only their beginning, with secrets hidden, is in the report and in the checks: the rest of each of these command lines was not judged by any check. Some programs (Java with a long class path, build tools) have long command lines; a program can also pad its command line to push what it does out of sight.",
            crate::procinfo::CMDLINE_BYTES / 1024,
            crate::procinfo::CMDLINE_ARGS,
            crate::procinfo::CMDLINE_TOTAL / (1024 * 1024)
        ))
        .verify(Verify::cmd("wc -c").arg(format!("/proc/{}/cmdline", first.pid))),
    );
}

/// A process whose main thread has ended while other threads run on: a process list shows it as a
/// zombie, with no program, command line or open files, while it keeps running.
fn main_thread_gone(ctx: &ScanCtx, p: &ProcInfo) -> Finding {
    let user = crate::procinfo::user_name(&ctx.accounts, p.uid);
    let tid = p.live_thread.unwrap_or(p.pid);
    let program = p.exe.as_deref().unwrap_or("?");
    Finding::new(
        Severity::Medium,
        MODULE,
        "PROC-MAIN-THREAD-GONE",
        format!("A process of {user} looks dead but runs on in another thread: {}", p.display_name()),
    )
    .pid(p.pid)
    .evidence(format!(
        // proc-unchecked: text for the person, not a read
        "PID {} (user {user}, parent PID {}) is a zombie (state Z), and its thread {tid} still runs\nexe={program} (read through /proc/{}/task/{tid})\ncmdline=\"{}\"",
        p.pid,
        p.ppid,
        p.pid,
        clip(&p.cmdline_str(), 300)
    ))
    .about([p.subject(ctx)])
    .description("The process's main thread has ended while its other threads run on. A process list then shows it as a zombie, a process that has ended, without its program, command line or open files, while it still runs and holds them. Programs very rarely end their main thread this way; malware can, to look dead. Its program and connections are checked through the thread that runs.")
    .verify(Verify::cmd("ls").arg(format!("/proc/{}/task", p.pid)))
    .verify(Verify::cmd("ls -l").arg(format!("/proc/{}/task/{tid}/exe", p.pid)))
    .verify(Verify::cmd("cat").arg(format!("/proc/{}/task/{tid}/cmdline", p.pid)))
}

/// A process that ran another program at every reading (see `ProcInfo::program_changing`).
fn program_changing(ctx: &ScanCtx, p: &ProcInfo) -> Finding {
    let user = crate::procinfo::user_name(&ctx.accounts, p.uid);
    let parent = ctx.processes.iter().find(|q| q.pid == p.ppid).map(|q| q.display_name()).unwrap_or_else(|| "?".into());
    Finding::new(
        Severity::Medium,
        MODULE,
        "PROC-PROGRAM-CHANGING",
        format!("A process of {user} ran another program each time it was read (PID {})", p.pid),
    )
    .evidence(format!(
        "PID {} (user {user}, parent PID {} {parent}) ran another program at each of {} readings; its sockets: {}",
        p.pid,
        p.ppid,
        crate::procinfo::PROGRAM_TRIES,
        p.socket_fds.len()
    ))
    .about([format!("a process of {user} that keeps running another program, started by {parent}")])
    .description("The process keeps its id and start time but runs a new program again and again, so no program, command line or environment could be read of it as one: it is listed with what belongs to the process itself (its user, its parent and its connections), and the checks of its program are not made. A program runs another one when it starts, once; one that never stops doing so may be hiding what it is from a scan.")
    .verify(Verify::cmd("ls -l").arg(format!("/proc/{}/exe", p.pid)))
    .verify(Verify::cmd("cat").arg(format!("/proc/{}/cmdline", p.pid)))
}

/// Where in a home folder a program runs from, and how unexpected that is. Programs in a home folder
/// come from no package.
fn home_place(exe: &str, cfg: &Config) -> Option<(Severity, &'static str)> {
    let rest = match exe.strip_prefix("/home/") {
        Some(rest) => rest.split_once('/')?.1,
        None => exe.strip_prefix("/root/")?,
    };
    Some(match risky_home_place(exe, cfg) {
        // programs unpack helpers into caches; downloads and hidden files are less expected
        Some("a cache folder") => (Severity::Low, "a cache folder"),
        Some(place) => (Severity::Medium, place),
        None if !rest.contains('/') => (Severity::Medium, "the home folder itself"),
        None if rest.split('/').any(|part| part.starts_with('.')) => (Severity::Low, "a hidden folder"),
        None => (Severity::Low, "a folder in a home folder"),
    })
}

/// What one process gives away by itself: a known malware name, a library path that it was started
/// with, what it keeps the processor busy with, memory that it can write and run, where its program
/// is, and a program that has been deleted or replaced. `None` when the process has no program file to
/// look at (nothing more is asked of it).
fn audit_process<'a>(
    ctx: &ScanCtx,
    col: &mut Collector,
    p: &'a ProcInfo,
    uptime: Option<f64>,
    library_paths: &mut BTreeMap<String, Vec<&'a ProcInfo>>,
    writable: &mut BTreeMap<&'a str, Vec<&'a ProcInfo>>,
) -> Option<()> {
    let cfg = ctx.cfg;
    // known malware names
    let names = p.candidate_names();
    if let Some(bad) = names.iter().find(|n| cfg.known_malware_names.iter().any(|m| m.eq_ignore_ascii_case(n))) {
        col.push(
            Finding::new(
                Severity::Critical,
                MODULE,
                "PROC-MALWARE-NAME",
                format!("Process with a known malware name: {bad}"),
            )
            .pid(p.pid)
            .evidence(evidence(p))
            .about([format!("{} {}: goes by {bad}]", p.subject(ctx), crate::procinfo::CLAIM)])
            .description("The name matches known malware (e.g. crypto miners such as xmrig or kinsing).")
            .verify_all(verify(p)),
        );
    }

    let exe = p.exe_path()?;

    for dir in p.ld_library_path.as_deref().unwrap_or("").split(':').filter(|d| !d.is_empty()) {
        // AppImages run from their own mount point in /tmp
        let temp = cfg.is_temp_path(dir) && !dir.starts_with("/tmp/.mount_");
        if temp || dir.starts_with('.') {
            library_paths.entry(dir.to_string()).or_default().push(p);
        }
    }

    if let Some((percent, alive)) = uptime.and_then(|up| average_cpu(ctx, p, up)) {
        // compilers installed by rustup are in the home folder but are installed programs
        let system = STANDARD_PREFIXES.iter().any(|d| exe.starts_with(d))
            || exe.contains("/.rustup/toolchains/")
            || is_appimage_mount(ctx.sys, exe);
        // browsers, compilers, players and indexers are busy by nature (installed ones only)
        let heavy = system && p.is_program(&cfg.cpu_heavy_programs);
        // an installed program must stay busy much longer than an unknown one
        let needed = if system { f64::from(cfg.high_cpu_minutes) * 60.0 } else { CPU_MIN_SECONDS };
        if !heavy && cfg.high_cpu_percent > 0 && alive >= needed && percent >= f64::from(cfg.high_cpu_percent) {
            col.push(
                    Finding::new(if system { Severity::Low } else { Severity::Medium }, MODULE, "PROC-HIGH-CPU", format!("Process using a lot of CPU: {}", p.display_name()))
                        .evidence(format!("{}\naverage CPU since it started: {percent:.0} % (100 % = one core)", evidence(p)))
                        .about([p.subject(ctx)])
                        .description("The process has kept the processor busy for a long time. Games, video encoding and compilers do that; so do crypto miners, which is why unknown programs outside the system folders are worth a look.")
                        .verify_all(verify(p))
                        .verify(Verify::cmd("ps -o pid,user,%cpu,etime,cmd -p").arg(p.pid)),
                );
        }
    }

    if exe.starts_with("/memfd:") {
        col.push(
                Finding::new(Severity::Critical, MODULE, "PROC-MEMFD", format!("Fileless process running from memory: {}", p.display_name()))
                    .pid(p.pid)
.evidence(evidence(p))
                    .about([p.subject(ctx)])
                    .description("The binary was loaded from a memfd (an anonymous memory area) and does not exist on disk. Fileless malware uses this to avoid file scanning.")
                    .verify_all(verify(p))
                    .verify(Verify::cmd("cp").arg(format!("/proc/{}/exe", p.pid)).arg(format!("/root/pid{}-memfd.bin", p.pid)).comment("keep a copy for analysis")),
            );
        return None;
    }

    let program = exe.strip_suffix(" (deleted)").unwrap_or(exe).rsplit('/').next().unwrap_or("");
    if crate::mapped::NEVER_GENERATE_CODE.contains(&program) {
        audit_code_in_memory(ctx, col, p, program, exe);
    }

    if in_writable_place(exe) && !p.forged() && !is_appimage_mount(ctx.sys, exe) {
        writable.entry(p.exe.as_deref().unwrap_or(exe)).or_default().push(p);
    }

    if is_appimage_mount(ctx.sys, exe) {
        col.push(
                Finding::new(Severity::Low, MODULE, "PROC-APPIMAGE", format!("Program running from an AppImage: {}", p.display_name()))
                    .pid(p.pid)
.evidence(evidence(p))
                    .about([p.subject(ctx)])
                    .description("AppImages mount themselves under /tmp while they run. That is how they work; check that you started this one.")
                    .verify_all(verify(p))
                    .verify("grep mount_ /proc/mounts"),
            );
    } else if cfg.is_temp_path(exe) {
        let hidden = exe.rsplit('/').next().map(|n| n.starts_with('.')).unwrap_or(false);
        col.push(
                Finding::new(
                    if hidden || exe.contains("/shm/") { Severity::Critical } else { Severity::High },
                    MODULE,
                    "PROC-TMP-EXE",
                    format!("Process running from a temporary directory: {exe}"),
                )
                .pid(p.pid)
.evidence(evidence(p))
                .description("Programs in /tmp, /var/tmp, /dev/shm or /run are unusual in production and a common foothold for attackers (hidden names starting with a dot are extra suspicious).")
                .verify_all(verify(p)),
            );
    }

    if p.exe_deleted() {
        // a package explains it only when it replaced the file or the log shows its removal
        let pkg_dir = super::correlate::package_explains_deletion(ctx, p);
        // an application that updated itself: the next version is next to the old one
        let updated = !pkg_dir && super::correlate::updated_away(ctx, exe);
        // a program in a temporary folder that also deleted itself is the clearest sign there is
        let sev = if pkg_dir || updated {
            Severity::Low
        } else if cfg.is_temp_path(exe) {
            Severity::Critical
        } else {
            Severity::High
        };
        col.push(
                Finding::new(sev, MODULE, "PROC-DELETED", format!("The process binary has been deleted: {exe}"))
                    .pid(p.pid)
.evidence(evidence(p))
                    .description(if updated {
                        "The binary is gone while the process runs, and a newer version lies beside the folder it was in: an application that updated itself. Restart it to use the new version."
                    } else if pkg_dir {
                        "The binary was replaced on disk while the process runs, or its package was removed – a package upgrade or removal explains it. Restart the service (needrestart / checkrestart shows which)."
                    } else {
                        "The binary was removed from disk while the process runs. Malware often deletes itself after starting to avoid being found."
                    })
                    .verify_all(verify(p))
                    .verify("needrestart -r l   # if needrestart is installed"),
            );
    }
    Some(())
}

/// The libraries that a process loads before all others (`LD_PRELOAD`): each judged once, and at most
/// `PRELOAD_ENTRIES` of them.
fn audit_preload(ctx: &ScanCtx, col: &mut Collector, p: &ProcInfo) {
    let cfg = ctx.cfg;
    // each entry is judged once, and at most PRELOAD_ENTRIES of them: a process can name the same
    // library thousands of times to make the scan slow
    let (entries, dropped) = preload_entries(p.ld_preload.as_deref().unwrap_or(""));
    // Steam's overlay in Steam's own folders, in a process that started from the Steam client:
    // reported, quietly (Low), never left out
    let from_steam = entries.iter().any(|l| cfg.is_steam_library(Some(ctx.sys), l))
        && crate::modules::sandboxes::started_by_steam(p, ctx.processes);
    let approved = |l: &str| {
        // a bare name (Firefox sets LD_PRELOAD=libmozsandbox.so) is looked for beside the
        // program that runs, and is approved only if that file is where it belongs
        let beside = (!l.contains('/'))
            .then(|| p.exe_path().and_then(|e| e.rsplit_once('/')).map(|(dir, _)| format!("{dir}/{l}")))
            .flatten();
        // Mozilla's own sandbox library beside a Mozilla program, also one unpacked in a
        // home folder (a downloaded Firefox): no package owns that
        let mozilla = l == "libmozsandbox.so"
            && p.exe_path().and_then(|e| e.rsplit('/').next()).is_some_and(|name| {
                ["firefox", "plugin-container", "thunderbird", "librewolf", "waterfox"]
                    .iter()
                    .any(|m| name.starts_with(m))
            })
            && beside.as_deref().is_some_and(|f| ctx.sys.exists(f));
        mozilla || cfg.allowed_preload(Some(ctx.sys), Some(p), beside.as_deref().unwrap_or(l))
    };
    let steam_entry = |l: &str| from_steam && cfg.is_steam_library(Some(ctx.sys), l);
    // entries that are not skipped were not approved: Steam's own are the exception that is
    // still reported
    let unapproved = entries.iter().any(|&l| !approved(l) && !steam_entry(l));
    let steam_only = !unapproved && entries.iter().any(|&l| steam_entry(l));
    // entries that were not judged at all (more than the limit) always give a finding: what
    // they name could be anything, whatever the judged ones were
    let preload = p.ld_preload.as_ref().filter(|_| unapproved || steam_only || dropped > 0);
    if let Some(pre) = preload {
        if dropped > 0 {
            col.note(format!("proc_audit: {dropped} more LD_PRELOAD entries of process {} were not judged", p.pid));
        }
        let libs: Vec<&str> = entries.clone();
        // as the loader walks each path: a `..` or a link cannot hide a temporary folder
        let risky = libs.iter().any(|l| {
            let walked = cfg.preload_path(Some(ctx.sys), l);
            [*l, walked.as_str()]
                .iter()
                .any(|l| cfg.is_temp_path(l) || l.starts_with("/home/") || l.starts_with("/dev/shm"))
        });
        let sev = if steam_only && dropped == 0 {
            Severity::Low
        } else if risky && !steam_only {
            Severity::Critical
        } else if p.uid == 0 {
            Severity::High
        } else {
            Severity::Medium
        };
        col.push(
                Finding::new(sev, MODULE, "PROC-LD-PRELOAD", format!("Process runs with LD_PRELOAD: {}", p.display_name()))
                    .evidence(format!("{}\nLD_PRELOAD={}", evidence(p), entries.join(":")))
                    .about(libs.iter().map(|lib| format!("{} loads {lib}", p.subject(ctx))))
                    .description(if dropped > 0 {
                        format!("LD_PRELOAD loads libraries before all others and is used by user-mode rootkits to hide files and processes. This process names {dropped} more entries than the scanner judges (at most {PRELOAD_ENTRIES} different ones), so those were not looked at.")
                    } else if steam_only {
                        "The Steam client's overlay is loaded into a game, as Steam does it. It lies in a folder the user can write to, so it is listed, quietly, and never left out.".to_string()
                    } else {
                        "LD_PRELOAD loads a library before all others and is used by user-mode rootkits to hide files and processes.".to_string()
                    })
                    .verify(Verify::cmd("tr '\\0' '\\n' <").arg(format!("/proc/{}/environ", p.pid)).pipe(Verify::cmd("grep LD_PRELOAD")))
                    .verify(Verify::cmd("ls -l").arg(pre)),
            );
    }
}

/// Where a process works and runs from: a working directory in shared memory, and root from a path
/// outside the package folders.
fn audit_place(ctx: &ScanCtx, col: &mut Collector, p: &ProcInfo) {
    let cfg = ctx.cfg;
    let Some(exe) = p.exe_path() else { return };
    if let Some(cwd) = &p.cwd {
        if cwd.starts_with("/dev/shm") {
            col.push(
                Finding::new(
                    Severity::Medium,
                    MODULE,
                    "PROC-SHM-CWD",
                    format!("Process working in /dev/shm: {}", p.display_name()),
                )
                .pid(p.pid)
                .evidence(evidence(p))
                .about([p.subject(ctx)])
                .description("The working directory is in shared memory, which is unusual for normal programs.")
                .verify_all(verify(p)),
            );
        }
    }

    if p.uid == 0 && !cfg.is_temp_path(exe) && !STANDARD_PREFIXES.iter().any(|d| exe.starts_with(d)) {
        let sev = if exe.starts_with("/home/") || exe.starts_with("/root/") { Severity::Medium } else { Severity::Low };
        col.push(
                Finding::new(sev, MODULE, "PROC-ROOT-ODD-PATH", format!("Root process from an unusual path: {exe}"))
                    .pid(p.pid)
.evidence(evidence(p))
                    .about([p.subject(ctx)])
                    .description("The process runs as root from a place outside /usr, /opt and similar package directories. Check that the program is known.")
                    .verify_all(verify(p))
                    .verify(Verify::cmd("dpkg -S").arg(exe)),
            );
    }
}

/// One finding for each program run from a home folder, and one for each packed program run from
/// any place users can write to.
fn check_writable_programs(ctx: &ScanCtx, col: &mut Collector, programs_run: &BTreeMap<&str, Vec<&ProcInfo>>) {
    for processes in programs_run.values() {
        let Some((first, exe)) = processes.first().and_then(|p| Some((*p, p.exe_path()?))) else { continue };
        let home = home_place(exe, ctx.cfg);
        let facts = processes.iter().find_map(|p| programs::of_process(ctx.sys, p));
        let packed = facts.as_ref().is_some_and(|f| f.upx);
        if home.is_none() && !packed {
            continue;
        }
        let mut shown = evidence(first);
        if processes.len() > 1 {
            let others: Vec<String> = processes.iter().skip(1).take(10).map(|p| p.pid.to_string()).collect();
            shown.push_str(&format!(
                "
{} processes run it, also PID {}",
                processes.len(),
                others.join(", ")
            ));
        }
        shown.push_str(&format!(
            "
the program: {}",
            facts.as_ref().map(Facts::line).unwrap_or_else(|| "(content not checked)".into())
        ));
        let subject =
            format!("{exe} {}", facts.as_ref().map(Facts::hash).unwrap_or_else(|| "(content not checked)".into()));
        if let Some((severity, place)) = home {
            col.push(
                Finding::new(severity, MODULE, "PROC-HOME-EXE", format!("Process running from {place}: {exe}"))
                    .evidence(shown.clone())
                    .about([&subject])
                    .description("The program belongs to no package and runs from a home folder. Something you downloaded, built or installed for yourself looks like this; so does malware that arrived as a download. Check that you know it.")
                    .verify_all(verify(first))
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(exe)),
            );
        }
        if packed {
            col.push(
                Finding::new(Severity::High, MODULE, "PROC-PACKED", format!("Packed program (UPX) running from a folder users can write to: {exe}"))
                    .evidence(shown)
                    .about([&subject])
                    .description("UPX packs a program so that its contents cannot be read from the file. A few programs are shipped like that, but malware that arrives in a home or temporary folder often is. Look the hash up on VirusTotal or MalwareBazaar before anything else.")
                    .verify_all(verify(first)),
            );
        }
    }
}

/// Processes younger than this are not judged by their CPU use.
const CPU_MIN_SECONDS: f64 = 600.0;

/// Average CPU use of a process since it started, in percent of one core, and its age in seconds.
/// `None` for young processes.
fn average_cpu(ctx: &ScanCtx, p: &ProcInfo, uptime: f64) -> Option<(f64, f64)> {
    let stat = p.read_file(ctx.sys, "stat")?;
    let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let ticks = |i: usize| rest.get(i).and_then(|v| v.parse::<f64>().ok());
    // fields 14, 15 and 22 of stat; the kernel reports them in 1/100 seconds
    let (user, system, started) = (ticks(11)?, ticks(12)?, ticks(19)?);
    let alive = uptime - started / 100.0;
    (alive >= CPU_MIN_SECONDS).then(|| ((user + system) / 100.0 / alive * 100.0, alive))
}

/// After updates, many running programs have a replaced binary. Several of those (Low, from package
/// folders) become one finding that lists what to restart.
fn group_restart_needed(col: &mut Collector, from: usize) {
    let tail: Vec<Finding> = col.findings.split_off(from);
    let (stale, mut keep): (Vec<Finding>, Vec<Finding>) =
        tail.into_iter().partition(|f| f.rule == "PROC-DELETED" && f.severity == Severity::Low);
    if stale.len() < 2 {
        keep.extend(stale);
        col.findings.extend(keep);
        return;
    }
    let mut names: Vec<String> =
        stale.iter().map(|f| f.title.rsplit('/').next().unwrap_or("?").trim().to_string()).collect();
    names.sort();
    names.dedup();
    let evidence: Vec<String> = stale.iter().map(|f| f.evidence.lines().next().unwrap_or("").to_string()).collect();
    // each program, from "...: /usr/bin/name"
    let programs: Vec<String> =
        stale.iter().filter_map(|f| f.title.split_once(": ").map(|(_, exe)| exe.to_string())).collect();
    keep.push(
        Finding::new(
            Severity::Low,
            MODULE,
            "PROC-DELETED",
            format!("{} running programs were updated on disk and need a restart: {}", stale.len(), names.join(", ")),
        )
        .evidence(evidence.join("\n"))
        .about(programs)
        .description("The programs on disk were replaced by a package update while the old versions keep running, so the old (possibly vulnerable) code is still in use. Restart them, or log out and in again, or reboot. Binaries deleted outside the package folders (/usr, /opt) are reported separately and are more suspicious.")
        .verify("needrestart -r l")
        .verify("ls -l /proc/*/exe 2>/dev/null | grep deleted"),
    );
    col.findings.extend(keep);
}

/// The most distinct LD_PRELOAD entries of one process that are judged.
const PRELOAD_ENTRIES: usize = 64;

/// The distinct entries of an LD_PRELOAD value, in order, up to [`PRELOAD_ENTRIES`], and how many
/// distinct ones were left out.
pub fn preload_entries(value: &str) -> (Vec<&str>, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut unique: Vec<&str> = Vec::new();
    for entry in value.split([':', ' ']).filter(|l| !l.is_empty()) {
        if seen.insert(entry) {
            unique.push(entry);
        }
    }
    let dropped = unique.len().saturating_sub(PRELOAD_ENTRIES);
    unique.truncate(PRELOAD_ENTRIES);
    (unique, dropped)
}

/// The home folder of the ordinary user whose shell this is: what such a shell loads is often the
/// user's own doing (Steam's overlay, conda's libraries). None for any other program and for a shell
/// with root's or a service's rights, where a file from a user's folder is a planted one.
fn own_home_of_shell<'a>(ctx: &'a ScanCtx, p: &ProcInfo, program: &str) -> Option<&'a str> {
    let ordinary = |uid: u32| uid >= 1000 && uid != 65534;
    if !["bash", "dash"].contains(&program) || !ordinary(p.uid) || !p.euid.is_none_or(ordinary) {
        return None;
    }
    let home = ctx.accounts.iter().find(|a| a.uid == p.uid)?.home.trim_end_matches('/');
    (home.starts_with('/')).then_some(home)
}

/// How serious code of no package from `file` is in a program that never builds code: nothing in a
/// user's own shell for the Steam client's files and a mounted AppImage's, and Medium for the rest
/// of that user's home; Medium for what was built or copied into the system's folders; else High.
fn unowned_code_level(ctx: &ScanCtx, file: &str, own_home: Option<&str>) -> Option<Severity> {
    if let Some(home) = own_home {
        let inside = file.strip_prefix(home).filter(|rest| rest.starts_with('/'));
        let installed =
            inside.is_some_and(|rest| crate::exceptions::OWN_INSTALLATIONS.iter().any(|d| rest.starts_with(d)));
        if installed || is_appimage_mount(ctx.sys, file) {
            return None;
        }
        if inside.is_some() {
            return Some(Severity::Medium);
        }
    }
    let system = ["/usr/", "/lib/", "/lib64/", "/opt/"].iter().any(|d| file.starts_with(d));
    Some(if system { Severity::Medium } else { Severity::High })
}

/// The code in the memory of a program that never builds code while it runs
/// ([`crate::mapped::NEVER_GENERATE_CODE`]): executable memory that belongs to no file, and code
/// from files that no package installed.
fn audit_code_in_memory(ctx: &ScanCtx, col: &mut Collector, p: &ProcInfo, program: &str, exe: &str) {
    let Some(maps) = p.memory_map(ctx.sys) else { return };
    let areas = crate::mapped::anonymous_exec(&maps);
    if !areas.is_empty() {
        col.push(
            Finding::new(Severity::High, MODULE, "PROC-ANON-EXEC", format!("Executable memory of no file in {program}: {}", p.display_name()))
                .evidence(format!("{}\nexecutable memory of no file: {}", evidence(p), clip(&areas.join(", "), 600)))
                .about([p.subject(ctx)])
                .description("This program never builds code while it runs, yet part of its memory can be run and belongs to no file (anonymous memory, the heap or a stack). Injected shell code and payloads loaded into a process look like this.")
                .verify_all(verify(p))
                .verify(Verify::cmd("grep -E '^[^ ]+ ..x. [0-9a-f]+ 00:00 0 '").arg(format!("/proc/{}/maps", p.pid))),
        );
    }
    // which files count as a package's is known only where the process sees the host's files, and
    // only on a computer with a package database
    if p.mounts.is_some() || ctx.sys.dpkg_index().listed.is_empty() {
        return;
    }
    let own = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    // a file an update replaced while the program runs is judged by the one at its path now
    let files: Vec<(String, String)> = crate::mapped::code_files(&maps)
        .into_iter()
        .map(|shown| (shown.strip_suffix(" (deleted)").unwrap_or(&shown).to_string(), shown))
        .filter(|(file, _)| file != own && !file.starts_with("/memfd:"))
        .collect();
    let paths: Vec<String> = files.iter().map(|(file, _)| file.clone()).chain([own.to_string()]).collect();
    let owned = crate::pkgverify::owners(ctx.sys, &paths, crate::pkgverify::Check::Recorded);
    // a shell of no package (Nix, Homebrew, conda) runs the libraries it was built with
    if !owned.contains_key(own) {
        return;
    }
    let own_home = own_home_of_shell(ctx, p, program);
    let judged: Vec<(Severity, &(String, String))> = files
        .iter()
        .filter(|(file, _)| !owned.contains_key(file))
        .filter_map(|file| Some((unowned_code_level(ctx, &file.0, own_home)?, file)))
        .collect();
    let Some(severity) = judged.iter().map(|(level, _)| *level).max().filter(|_| p.is_still_there(ctx.sys)) else {
        return;
    };
    let foreign: Vec<&(String, String)> = judged.into_iter().map(|(_, file)| file).collect();
    let shown: Vec<&str> = foreign.iter().map(|(_, shown)| shown.as_str()).collect();
    col.push(
        Finding::new(severity, MODULE, "PROC-UNOWNED-CODE", format!("{program} runs code that no package installed: {}", p.display_name()))
            .pid(p.pid)
            .evidence(format!("{}\ncode of no package: {}", evidence(p), clip(&shown.join(", "), 700)))
            .about(foreign.iter().map(|(file, _)| format!("{} runs {file}", p.subject(ctx))))
            .description("This program never builds code while it runs and loads only its package's libraries, yet it runs a file that no package installed. Under /usr or /opt that may be something built by hand (a PAM or NSS module); in the folders of the user whose shell it is, something they set LD_LIBRARY_PATH or LD_PRELOAD to; anywhere else it is a library planted in the program, for example with LD_PRELOAD or by writing into its memory.")
            .verify_all(verify(p))
            .verify(Verify::cmd("grep -F").arg(foreign[0].0.as_str()).arg(format!("/proc/{}/maps", p.pid)))
            .verify(Verify::cmd("dpkg -S").arg(foreign[0].0.as_str())),
    );
}
