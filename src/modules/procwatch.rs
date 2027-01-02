//! More process checks (part of `proc_audit`): traced processes (code injection, password theft)
//! and mounts that hide processes or replace system files.

use super::common::{clip, clip_id};
use super::proc_audit::MODULE;
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::procinfo::{basename, is_program_path, status_field, ProcInfo};
use crate::verify::Verify;

/// Programs that hold passwords or keys, or decide who may log in.
const SENSITIVE: [&str; 24] = [
    "sshd",
    "sshd-session",
    "sshd-auth",
    "sudo",
    "su",
    "login",
    "passwd",
    "ssh",
    "ssh-agent",
    "gpg-agent",
    "gnome-keyring-daemon",
    "kwalletd5",
    "kwalletd6",
    "keepassxc",
    "firefox",
    "firefox-esr",
    "chromium",
    "chrome",
    "brave",
    "thunderbird",
    "sddm-helper",
    "gdm-session-worker",
    "polkitd",
    "kscreenlocker_greet",
];

const DEBUGGERS: [&str; 10] =
    ["gdb", "lldb", "lldb-server", "strace", "ltrace", "rr", "perf", "valgrind", "dlv", "delve"];

/// How worrying it is that the program `tracer_exe` traces `tracee`. `None` for the normal cases,
/// which the tracer qualifies for by its program file only.
pub fn judge_trace(tracee: &str, tracee_exe: &str, tracer_exe: &str) -> Option<Severity> {
    let folder = |p: &str| p.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
    // browsers trace their own parts, and Wine its programs (also Steam's own Wine in the home
    // folder, but only for Wine programs, and never for one that holds keys or logins)
    let sensitive = SENSITIVE.contains(&tracee);
    let wine = !sensitive
        && is_program_path(tracer_exe, &["wineserver"])
        && (crate::exceptions::is_under_usr(tracer_exe)
            || crate::exceptions::comes_from(tracer_exe, &[crate::exceptions::Origin::Opt])
            || basename(tracee_exe).starts_with("wine"));
    let own_family = (!tracee_exe.is_empty()
        && crate::exceptions::is_under_usr(tracee_exe)
        && folder(tracee_exe) == folder(tracer_exe)
        && !["/usr/bin", "/usr/sbin"].contains(&folder(tracee_exe).as_str()))
        || wine;
    if own_family {
        return None;
    }
    let debugger = crate::exceptions::is_under_usr(tracer_exe) && is_program_path(tracer_exe, &DEBUGGERS);
    Some(match (sensitive, debugger) {
        (true, false) => Severity::Critical,
        (true, true) => Severity::High,
        (false, false) => Severity::High,
        (false, true) => Severity::Low,
    })
}

pub(crate) fn check_tracing(ctx: &ScanCtx, col: &mut Collector) {
    for p in ctx.processes {
        if crate::deadline::passed() {
            break;
        }
        let Some(status) = p.read_file(ctx.sys, "status") else { continue };
        let tracer_pid: u32 = status_field(&status, "TracerPid").and_then(|v| v.parse().ok()).unwrap_or(0);
        if tracer_pid == 0 {
            continue;
        }
        let tracer: Option<&ProcInfo> = ctx.processes.iter().find(|t| t.pid == tracer_pid || t.tgid == tracer_pid);
        let name = tracer.map(|t| t.display_name()).unwrap_or_else(|| "a process that is not listed".into());
        let tracer_exe = tracer.and_then(|t| t.exe_path()).unwrap_or("");
        let Some(severity) = judge_trace(&p.display_name(), p.exe_path().unwrap_or(""), tracer_exe) else { continue };
        col.push(
            Finding::new(severity, MODULE, "PROC-TRACED", format!("{} is being traced by {name}", p.display_name()))
                .evidence(format!(
                    "PID {} exe={}\ntraced by PID {tracer_pid} exe={}",
                    p.pid,
                    p.exe.as_deref().unwrap_or("?"),
                    if tracer_exe.is_empty() { "?" } else { tracer_exe }
                ))
                .about([format!("{} traced by {}", p.subject(ctx), tracer.map_or_else(|| format!("{name} {}", crate::finding::UNKNOWN), |t| t.subject(ctx)))])
                .description("A tracing process can read everything the other one handles (passwords, keys) and change what it does. Developers do this with debuggers; attackers inject code into sshd, sudo or browsers this way.")
                .verify(Verify::cmd("grep TracerPid").arg(format!("/proc/{}/status", p.pid)))
                .verify(Verify::cmd("ps -o pid,user,etime,cmd -p").arg(tracer_pid))
                .verify(Verify::cmd("ls -l").arg(format!("/proc/{tracer_pid}/exe"))),
        );
    }
}

// ---------------------------------------------------------------- tools started by applications

const BROWSERS: [&str; 9] =
    ["firefox", "firefox-esr", "chromium", "chrome", "brave", "thunderbird", "msedge", "vivaldi-bin", "opera"];
const VIEWERS: [&str; 9] =
    ["soffice.bin", "evince", "okular", "atril", "xreader", "zathura", "mupdf", "eog", "gwenview"];
/// Programs that fetch or send whatever they are told to.
pub(crate) const FETCHERS: [&str; 8] =
    ["curl", "wget", "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat"];
const SCRIPTING: [&str; 7] = ["sh", "bash", "dash", "zsh", "python3", "perl", "ruby"];

/// Does a browser start this as part of its job: its helpers, with the helper's manifest file or the
/// add-on's address as an argument, and `xdg-open` and its relatives to open files? By the program
/// itself (an interpreter's is the script it is given) and its own arguments: the same words in an
/// address or in the text of `sh -c` say nothing about what runs.
fn browsers_helper(command: &[String]) -> bool {
    const HELPERS: [&str; 2] = ["native-messaging-hosts", "NativeMessagingHosts"];
    let name = |path: &str| crate::procinfo::basename(path).to_string();
    let Some(program) = command.first() else { return false };
    let scripted = SCRIPTING.contains(&name(program).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
        || name(program).starts_with("python");
    let (program, arguments) = match command.get(1) {
        Some(script) if scripted && !script.starts_with('-') => (script, &command[2..]),
        _ if scripted => return false,
        _ => (program, &command[1..]),
    };
    let in_helpers = |path: &str| path.starts_with('/') && path.split('/').any(|part| HELPERS.contains(&part));
    ["xdg-open", "xdg-mime", "xdg-settings"].contains(&name(program).as_str())
        || in_helpers(program)
        || arguments.iter().any(|a| a.starts_with("chrome-extension://") || in_helpers(a) && a.ends_with(".json"))
}

/// How worrying it is that `tool`, with the command line `command`, was started below the
/// application `app`.
pub fn judge_spawn(app: &str, tool: &str, command: &[String]) -> Option<Severity> {
    // a download tool is no helper of a browser, whatever it is told to fetch
    if !FETCHERS.contains(&tool) && browsers_helper(command) {
        return None;
    }
    let stem = tool.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let fetcher = FETCHERS.contains(&tool);
    let script = SCRIPTING.contains(&tool) || stem == "python";
    if VIEWERS.contains(&app) && (fetcher || script) || BROWSERS.contains(&app) && fetcher {
        Some(Severity::High)
    } else if BROWSERS.contains(&app) && script {
        Some(Severity::Medium)
    } else {
        None
    }
}

/// Shells, interpreters and download tools started by a browser, mail client or document viewer.
pub(crate) fn check_app_spawns(ctx: &ScanCtx, col: &mut Collector) {
    let by_pid: std::collections::HashMap<u32, &ProcInfo> = ctx.processes.iter().map(|p| (p.pid, p)).collect();
    for p in ctx.processes {
        if crate::deadline::passed() {
            break;
        }
        let tool = p.display_name();
        // look a few levels up: viewer -> shell -> curl
        let mut parent = by_pid.get(&p.ppid);
        for _ in 0..4 {
            let Some(app) = parent else { break };
            if let Some(severity) = judge_spawn(&app.display_name(), &tool, &p.cmdline) {
                col.push(
                    Finding::new(severity, MODULE, "PROC-APP-SPAWN", format!("{} started {tool}", app.display_name()))
                        .pid(p.pid)
.evidence(format!("PID {} exe={}\ncmdline=\"{}\"\nstarted below PID {} ({})", p.pid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300), app.pid, app.display_name()))
                        .about([format!("{} started {} {}: {}]", app.subject(ctx), p.subject(ctx), crate::procinfo::CLAIM, clip_id(&p.cmdline_str(), 200))])
                        .description("A browser, mail program or document viewer does not normally run shells or download tools. A malicious page, attachment or macro does exactly that.")
                        .verify(Verify::cmd("pstree -asp").arg(p.pid))
                        .verify(Verify::cmd("ps -o pid,ppid,user,lstart,cmd -p").arg(format!("{},{}", p.pid, app.pid))),
                );
                break;
            }
            parent = by_pid.get(&app.ppid);
        }
    }
}

/// One line of /proc/<pid>/mountinfo: (mount point, root within the file system, type, source).
pub fn parse_mount(line: &str) -> Option<(String, String, String, String)> {
    let (left, right) = line.split_once(" - ")?;
    let mut left = left.split_whitespace().skip(3);
    let (root, point) = (left.next()?, left.next()?);
    let mut right = right.split_whitespace();
    Some((
        point.replace("\\040", " "),
        root.to_string(),
        right.next()?.to_string(),
        right.next().unwrap_or("").to_string(),
    ))
}

/// Folders where nothing is normally mounted over single files or subfolders.
const PROTECTED: [&str; 11] = [
    "/etc",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/lib",
    "/usr/libexec",
    "/usr/local",
    "/var/lib/dpkg",
    "/var/spool/cron",
];

/// Does `/etc/fstab` mount this btrfs subvolume there? A system on btrfs may keep `/usr/local` or
/// `/var/spool` in a subvolume of its own, which looks like a part of a file system mounted over the
/// folder. `options`: those of the file system, the last part of the line in mountinfo.
fn subvolume_of_fstab(fstab: &str, point: &str, root: &str, options: &str) -> bool {
    let id = options.split(',').find_map(|o| o.strip_prefix("subvolid="));
    fstab.lines().map(str::trim).filter(|l| !l.starts_with('#')).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, at, "btrfs", chosen, ..] = fields[..] else { return false };
        let at = at.replace("\\040", " ");
        (at == point || at.strip_suffix('/') == Some(point))
            && chosen.split(',').any(|o| match o.split_once('=') {
                Some(("subvol", name)) => name.trim_matches('/') == root.trim_matches('/').replace("\\040", " "),
                Some(("subvolid", number)) => id == Some(number),
                _ => false,
            })
    })
}

/// Does this mount hide something? (severity, reason)
pub fn judge_mount(point: &str, root: &str, kind: &str) -> Option<(Severity, &'static str)> {
    if let Some(rest) = point.strip_prefix("/proc/") {
        let first = rest.split('/').next().unwrap_or("");
        if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
            return Some((Severity::Critical, "covers a process folder, which hides that process from ps and top"));
        }
        let usual = ["binfmt_misc", "nfsd", "autofs", "fuse.lxcfs"].contains(&kind);
        return (!usual).then_some((Severity::Medium, "is mounted over part of /proc"));
    }
    let inside = PROTECTED.iter().any(|d| point == *d || point.starts_with(&format!("{d}/")));
    if !inside || kind == "autofs" {
        return None;
    }
    // a whole partition for /usr or /etc is ordinary; part of one, or memory, is not
    let part = root != "/";
    let memory = ["tmpfs", "ramfs", "overlay"].contains(&kind);
    (part || memory).then_some((Severity::High, "is mounted over system files, which replaces what programs see there"))
}

pub(crate) fn check_mounts(ctx: &ScanCtx, col: &mut Collector) {
    // PID 1 shows the machine's own view, also from inside a sandboxed service
    let Some((source, text)) =
        ["/proc/1/mountinfo", "/proc/self/mountinfo"].iter().find_map(|p| Some((*p, ctx.sys.read_string(p).ok()?)))
    else {
        return;
    };
    let fstab = ctx.sys.read_string("/etc/fstab").unwrap_or_default();
    for line in text.lines() {
        let Some((point, root, kind, from)) = parse_mount(line) else { continue };
        let Some((severity, why)) = judge_mount(&point, &root, &kind) else { continue };
        let options = line.rsplit(' ').next().unwrap_or("");
        if kind == "btrfs" && subvolume_of_fstab(&fstab, &point, &root, options) {
            continue;
        }
        col.push(
            Finding::new(severity, MODULE, "PROC-HIDDEN-MOUNT", format!("Something is mounted over {point}"))
                .evidence(format!("{source}: {}", clip(line, 300)))
                .about([format!("{point}: {kind} from {from}, part {root}")])
                .description(format!("A mount from {from} ({kind}, part {root}) {why}. This needs root and is a way to hide or swap files without a rootkit."))
                .verify(Verify::cmd("findmnt").arg(&point))
                .verify(Verify::cmd("grep -F --").arg(&point).fixed("/proc/1/mountinfo")),
        );
    }
}
