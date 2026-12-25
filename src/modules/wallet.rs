//! Who asks the password wallet (part of `proc_audit`, full scan only): listens on the user's D-Bus
//! session bus for a short time for requests to the Secret Service (GNOME Keyring, KWallet,
//! KeePassXC) and to KWallet. `dbus-monitor --profile` prints only who asked for what, so passwords
//! never pass through the scanner.

use super::common::{clip, risky_home_place};
use super::proc_audit::MODULE;
use super::secrets::{foreign_note, without_exception};
use super::{Collector, ScanCtx};
use crate::config::Config;
use crate::exceptions;
use crate::external_tools::{find_binary, run_capture};
use crate::finding::{Finding, Severity};
use crate::procinfo::{read_proc, ProcInfo};
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MATCHES: [&str; 4] = [
    "interface='org.freedesktop.Secret.Service'",
    "interface='org.freedesktop.Secret.Item'",
    "interface='org.freedesktop.Secret.Collection'",
    "interface='org.kde.KWallet'",
];

/// Programs that can send any request typed on a command line or written in a script.
const GENERAL_TOOLS: [&str; 14] = [
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "bash",
    "sh",
    "dash",
    "secret-tool",
    "gdbus",
    "dbus-send",
    "busctl",
    "qdbus",
    "kwallet-query",
];

/// A method call line of `dbus-monitor --profile`: (sender, interface, member).
pub fn parse_call(line: &str) -> Option<(&str, &str, &str)> {
    // type, time, serial, sender, destination, path, interface, member
    let f: Vec<&str> = line.split('\t').collect();
    (f.len() >= 8 && f[0] == "mc").then(|| (f[3], f[6], f[7]))
}

/// Does this call open the wallet or read from it? Queries such as "is the wallet enabled?" do not.
pub fn asks_for_secrets(member: &str) -> bool {
    ["GetSecrets", "GetSecret", "SearchItems", "Unlock", "OpenSession", "open", "openAsync", "openPath"]
        .contains(&member)
        || member.starts_with("read")
        || member.ends_with("List")
}

/// How worrying it is that this program asks the wallet: (severity, reason). `Low` is an installed
/// program doing so, which is normal.
pub fn judge_caller(cfg: &Config, names: &[String], exe: &str) -> (Severity, &'static str) {
    if exe.starts_with("/memfd:") || cfg.is_temp_path(exe) && !exe.starts_with("/tmp/.mount_") {
        return (Severity::Critical, "it runs from memory or a temporary folder");
    }
    if risky_home_place(exe, cfg).is_some()
        || crate::exceptions::program_origin(exe).deleted && !crate::exceptions::is_under_usr(exe)
    {
        return (Severity::High, "it runs from a download, cache or hidden folder, or its file is gone");
    }
    // "python3.13" is python
    if crate::procinfo::runs_any_code(crate::procinfo::basename(exe.trim_end_matches(" (deleted)")))
        || names.iter().any(|n| {
            GENERAL_TOOLS.contains(&n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
                || GENERAL_TOOLS.contains(&n.as_str())
        })
    {
        return (Severity::Medium, "it is a script or command line tool, which any script can use");
    }
    let installed = crate::exceptions::comes_from(
        exe,
        &[
            crate::exceptions::Origin::Package,
            crate::exceptions::Origin::Opt,
            crate::exceptions::Origin::Snap,
            crate::exceptions::Origin::Flatpak,
        ],
    );
    if installed {
        (Severity::Low, "an installed program")
    } else {
        (Severity::Medium, "it was not installed in the system folders")
    }
}

/// A user's session bus: (uid, gid, address).
pub(crate) fn sessions(ctx: &ScanCtx) -> Vec<(u32, u32, String)> {
    let own: Option<u32> = ctx.sys.read_string("/proc/self/status").ok().and_then(|s| {
        crate::procinfo::status_field(&s, "Uid").and_then(|v| v.split_whitespace().next().and_then(|u| u.parse().ok()))
    });
    let passwd = ctx.sys.read_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let (uid, gid): (u32, u32) = (f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
            let socket = format!("/run/user/{uid}/bus");
            let mine = ctx.privileged && uid >= 1000 || own == Some(uid);
            (mine && ctx.sys.exists(&socket)).then(|| (uid, gid, format!("unix:path={socket}")))
        })
        .take(3)
        .collect()
}

/// The command that runs `program` on the user's bus: as that user when the scan runs as root,
/// because a session bus only accepts its owner.
pub(crate) fn as_user(
    ctx: &ScanCtx,
    uid: u32,
    gid: u32,
    program: PathBuf,
    args: Vec<String>,
) -> Option<(PathBuf, Vec<String>)> {
    if !ctx.privileged || uid == 0 {
        return Some((program, args));
    }
    let setpriv = find_binary("setpriv")?;
    let mut all = vec![
        format!("--reuid={uid}"),
        format!("--regid={gid}"),
        "--clear-groups".to_string(),
        program.display().to_string(),
    ];
    all.extend(args);
    Some((setpriv, all))
}

/// [`as_user`] for a program that is run with a time limit of `secs` seconds. A program that runs
/// as another user cannot always be stopped by the scan (the nightly service has no CAP_KILL), so
/// `timeout -k 2 <secs>` runs next to it as that same user: it stops the program and, two seconds
/// later, kills it. Without `timeout` the program runs without that help.
pub(crate) fn as_user_limited(
    ctx: &ScanCtx,
    uid: u32,
    gid: u32,
    program: PathBuf,
    args: Vec<String>,
    secs: u64,
) -> Option<(PathBuf, Vec<String>)> {
    if !ctx.privileged || uid == 0 {
        return Some((program, args));
    }
    match find_binary("timeout") {
        Some(timeout) => {
            let mut limited = vec!["-k".to_string(), "2".to_string(), secs.to_string(), program.display().to_string()];
            limited.extend(args);
            as_user(ctx, uid, gid, timeout, limited)
        }
        None => as_user(ctx, uid, gid, program, args),
    }
}

/// A time budget for everything asked of one user's bus or sound server in a scan: each question
/// gets what is left of it (at most its own limit), and the first one that is not answered in time
/// ends the asking for that user. A service that never answers must not make the scan wait ten
/// seconds for every question.
pub struct Budget {
    deadline: std::time::Instant,
    expired: std::cell::Cell<bool>,
}

impl Budget {
    pub fn new(secs: u64) -> Budget {
        Budget { deadline: std::time::Instant::now() + Duration::from_secs(secs), expired: std::cell::Cell::new(false) }
    }

    /// The seconds a question may take: its own limit, or what is left if that is less. `None`
    /// when the budget is used up or a question was not answered in time.
    pub fn limit(&self, own: u64) -> Option<u64> {
        if self.expired.get() {
            return None;
        }
        let left = self.deadline.checked_duration_since(std::time::Instant::now())?.as_secs_f64().ceil() as u64;
        (left > 0).then_some(left.min(own))
    }

    /// A question was not answered in time: nothing more is asked.
    pub fn give_up(&self) {
        self.expired.set(true);
    }

    pub fn is_over(&self) -> bool {
        self.expired.get() || std::time::Instant::now() >= self.deadline
    }
}

/// Can the user's session bus be reached at all? Otherwise, why not: a check that could not connect
/// must not look like one that found nothing.
pub(crate) fn reach_bus(ctx: &ScanCtx, uid: u32, gid: u32, address: &str) -> Result<(), String> {
    let busctl = find_binary("busctl").ok_or("busctl is not installed")?;
    let args = vec![
        format!("--address={address}"),
        "--auto-start=no".into(),
        "call".into(),
        "org.freedesktop.DBus".into(),
        "/org/freedesktop/DBus".into(),
        "org.freedesktop.DBus".into(),
        "GetId".into(),
    ];
    let (program, args) = as_user_limited(ctx, uid, gid, busctl, args, 5).ok_or("setpriv is not installed")?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::external_tools::run_checked(&program, &args, 5).map(|_| ())
}

/// The program behind a bus name, looked up while it is still connected.
fn caller(ctx: &ScanCtx, uid: u32, gid: u32, address: &str, sender: &str) -> Option<ProcInfo> {
    let args = [
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetConnectionUnixProcessID",
        "s",
        sender,
    ];
    let mut all = vec![format!("--address={address}")];
    all.extend(args.iter().map(|a| a.to_string()));
    let (program, args) = as_user_limited(ctx, uid, gid, find_binary("busctl")?, all, 5)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_capture(&program, &args, 5).ok()?;
    // "u 1234"
    let pid: u32 = out.stdout.split_whitespace().nth(1)?.parse().ok()?;
    read_proc(ctx.sys, pid)
}

/// How long to wait for a listener to end after it was told to stop.
const STOP_WAIT: Duration = Duration::from_secs(3);

/// Listen on one bus for `secs` seconds: program (if still known) -> the calls it made.
fn listen(
    ctx: &ScanCtx,
    uid: u32,
    gid: u32,
    address: &str,
    secs: u64,
) -> Option<Vec<(Option<ProcInfo>, BTreeSet<String>)>> {
    let mut args = vec!["--address".to_string(), address.to_string(), "--profile".to_string()];
    args.extend(MATCHES.iter().map(|m| m.to_string()));
    listen_with(ctx, uid, gid, address, secs, find_binary("dbus-monitor")?, args)
}

/// [`listen`] with the listener's program and arguments given (the tests use a program that sleeps).
///
/// The listener runs as the user's own, and the scan may have no right to signal a process of
/// another user (the nightly service has no CAP_KILL). So the time limit is made by `timeout`,
/// which runs as that same user, next to the listener: it stops it after `secs` seconds and kills
/// it two seconds later. Whatever happens, nothing here waits without a limit.
pub fn listen_with(
    ctx: &ScanCtx,
    uid: u32,
    gid: u32,
    address: &str,
    secs: u64,
    monitor: PathBuf,
    monitor_args: Vec<String>,
) -> Option<Vec<(Option<ProcInfo>, BTreeSet<String>)>> {
    let mut limited = vec!["-k".to_string(), "2".to_string(), secs.to_string(), monitor.display().to_string()];
    limited.extend(monitor_args);
    let (program, args) = as_user(ctx, uid, gid, find_binary("timeout")?, limited)?;
    let mut child = crate::external_tools::trusted_command(&program.to_string_lossy())
        .ok()?
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    // the user's programs choose what the listener prints: lines, all of it and the queue are bounded
    let (send, receive) = mpsc::sync_channel::<Heard>(HEARD_QUEUE);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(out);
        let (mut total, mut line) = (0u64, Vec::new());
        loop {
            line.clear();
            let read = std::io::Read::take(&mut reader, HEARD_LINE as u64 + 1).read_until(b'\n', &mut line);
            let heard = match read {
                Ok(0) | Err(_) => break,
                Ok(_) if line.len() > HEARD_LINE => Heard::Over(format!("a line longer than {HEARD_LINE} bytes")),
                Ok(n) => {
                    total += n as u64;
                    if total > HEARD_TOTAL {
                        Heard::Over(format!("more than {} MiB in all", HEARD_TOTAL >> 20))
                    } else {
                        Heard::Line(String::from_utf8_lossy(&line).trim_end_matches(['\n', '\r']).to_string())
                    }
                }
            };
            let over = matches!(heard, Heard::Over(_));
            if send.send(heard).is_err() || over {
                break;
            }
        }
    });
    let end = Instant::now() + Duration::from_secs(secs);
    // the listener's output closing before this moment is a listener that could not start; at
    // the end of its time `timeout` stops it, a moment before `end`
    let early = end.checked_sub(Duration::from_secs(secs).min(Duration::from_secs(2)) / 2).unwrap_or(end);
    let mut calls: BTreeMap<String, (Option<ProcInfo>, BTreeSet<String>)> = BTreeMap::new();
    // the channel closes early if the listener could not start
    let mut heard_anything = false;
    let mut ended_early = false;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        // the module's time may end first (see `deadline`)
        if crate::deadline::passed() {
            break;
        }
        let left = crate::deadline::left().map_or(left, |module| left.min(module));
        let line = match receive.recv_timeout(left) {
            Ok(Heard::Line(line)) => line,
            Ok(Heard::Over(what)) => {
                ctx.sys.note_incomplete(format!(
                    "Incomplete: the scanner stopped listening on {address} early, because the listener printed {what}; requests for passwords after that were not seen"
                ));
                heard_anything = true;
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                ended_early = Instant::now() < early;
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
        };
        heard_anything = true;
        let Some((sender, interface, member)) = parse_call(&line) else { continue };
        if !asks_for_secrets(member) || calls.len() >= 50 && !calls.contains_key(sender) {
            continue;
        }
        let entry = calls
            .entry(sender.to_string())
            .or_insert_with(|| (caller(ctx, uid, gid, address, sender), BTreeSet::new()));
        entry.1.insert(format!("{interface}.{member}"));
    }
    // judged by when its output closed, not by whether it has ended by now: on a busy computer
    // the scanner may look only after `timeout` has stopped it at the end of its time
    let failed = !heard_anything && ended_early;
    // may be refused (another user's process); `timeout` ends it in any case
    let _ = child.kill();
    let until = Instant::now() + STOP_WAIT;
    while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(50));
    }
    if matches!(child.try_wait(), Ok(None)) {
        ctx.sys.note_incomplete(format!(
            "Incomplete: the listener on {address} did not end when it was told to; it was left running and not waited for"
        ));
    }
    (!failed).then(|| calls.into_values().collect())
}

/// What the listener's reader hands on: a line, or that a limit was reached.
enum Heard {
    Line(String),
    Over(String),
}

/// The longest line of the listener that is read (a call is a short line; a long one is data).
const HEARD_LINE: usize = 64 * 1024;
/// The most the listener's output is read, in all.
const HEARD_TOTAL: u64 = 64 * 1024 * 1024;
/// Lines read and not yet looked at; when it is full, the reader waits and so does the listener.
const HEARD_QUEUE: usize = 1024;

/// How worrying it is that this program owns the name. `None` for the usual providers, recognised
/// by their program file only.
pub fn judge_owner(cfg: &Config, name: &str, exe: &str) -> Option<Severity> {
    let usual = exceptions::SESSION_BUS_OWNERS.iter().find(|o| o.0 == name)?.1;
    let installed = crate::exceptions::comes_from(
        exe,
        &[
            crate::exceptions::Origin::Package,
            crate::exceptions::Origin::Opt,
            crate::exceptions::Origin::Snap,
            crate::exceptions::Origin::Flatpak,
        ],
    );
    if installed && crate::procinfo::is_program_path(exe, usual) {
        None
    } else if !installed || cfg.is_temp_path(exe) || risky_home_place(exe, cfg).is_some() {
        Some(Severity::High)
    } else {
        Some(Severity::Medium)
    }
}

/// The finding about the program `p` that owns `name`, if any: a program other than the usual ones,
/// or a usual one that runs foreign code.
pub fn judge_holder(ctx: &ScanCtx, uid: u32, name: &str, p: &ProcInfo) -> Option<Finding> {
    let judged = judge_owner(ctx.cfg, name, p.exe_path().unwrap_or(""));
    let usual = exceptions::SESSION_BUS_OWNERS.iter().find(|o| o.0 == name)?.1;
    // whoever owns a password wallet name gets no exceptions for the code it runs
    let code =
        if name == "org.freedesktop.portal.Desktop" { p.foreign_code(ctx) } else { p.foreign_code_strict(ctx.sys) };
    let clean = judged.is_some() || code.as_ref().is_some_and(|c| c.is_empty()) && p.is_program(usual);
    let (severity, title, foreign) = match judged {
        // the path proves nothing about what this program is
        judged if p.claimed().is_some() => (
            judged.unwrap_or(Severity::High).max(Severity::High),
            format!("A program that is not the installed one answers as {name}: {}", p.display_name()),
            p.mount_note(),
        ),
        _ if !clean => {
            let what = if code.is_some() { "runs foreign code" } else { "cannot be checked" };
            (
                without_exception(&code, Severity::High, Severity::Medium),
                format!("The program answering as {name} {what}: {}", p.display_name()),
                foreign_note(&code),
            )
        }
        Some(severity) => {
            (severity, format!("An unusual program answers as {name}: {}", p.display_name()), String::new())
        }
        None => return None,
    };
    Some(
        Finding::new(severity, MODULE, "PROC-SECRET-SERVICE", title)
            .about([format!("{} answers as {name}", p.subject(ctx))])
            .pid(p.pid)
.evidence(format!("PID {} UID {} exe={}\ncmdline=\"{}\"\nholds {name} on the session bus of user {uid}{foreign}", p.pid, p.uid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300)))
            .description("Programs send passwords to whoever holds this name, or ask it for files and screen pictures. Another wallet program you chose looks like this; so does an impostor, or code slipped into the usual program.")
            .verify(Verify::cmd("busctl --user status").arg(name))
            .verify(Verify::cmd("grep -E ' r.x. '").arg(format!("/proc/{}/maps", p.pid))),
    )
}

/// Who answers when a program asks for saved passwords or for the screen?
pub(crate) fn check_owners(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.is_live() {
        return;
    }
    for (uid, gid, address) in sessions(ctx) {
        if let Err(why) = reach_bus(ctx, uid, gid, &address) {
            col.gap(format!("Session bus of user {uid}: NOT CHECKED – it could not be asked ({why}), so who answers as the wallet and the desktop portal was not looked at"));
            continue;
        }
        let mut usual = Vec::new();
        for (name, _) in exceptions::SESSION_BUS_OWNERS {
            // a name nobody owns gives no answer
            let Some(p) = caller(ctx, uid, gid, &address, name) else { continue };
            if let Some(finding) = judge_holder(ctx, uid, name, &p) {
                col.push(finding);
            } else {
                usual.push(format!("{name}: {}", p.display_name()));
            }
        }
        if !usual.is_empty() {
            col.note(format!("Session bus of user {uid}: {}", usual.join(", ")));
        }
    }
}

pub(crate) fn watch(ctx: &ScanCtx, col: &mut Collector) {
    let secs = ctx.wallet_watch_secs;
    if secs == 0 || !ctx.sys.is_live() {
        return;
    }
    if find_binary("dbus-monitor").is_none() {
        col.note("Password wallet: dbus-monitor (package dbus-bin) is not installed, so requests to the wallet were not listened for");
        return;
    }
    let sessions = sessions(ctx);
    if sessions.is_empty() {
        col.note("Password wallet: no user session bus to listen on");
    }
    for (uid, gid, address) in sessions {
        let Some(calls) = listen(ctx, uid, gid, &address, secs) else {
            col.note(format!("Password wallet: could not listen on the session bus of user {uid}"));
            continue;
        };
        let mut normal = BTreeSet::new();
        for (process, asked) in calls {
            let asked = asked.into_iter().collect::<Vec<_>>().join(", ");
            let Some(p) = process else {
                col.push(
                    Finding::new(Severity::Low, MODULE, "PROC-SECRET-CALL", "A program that ended at once asked the password wallet")
                        .evidence(format!("session of user {uid}: {asked}"))
                        .about([format!("session of user {uid}: {asked} {}", crate::finding::UNKNOWN)])
                        .description("The program was gone before it could be identified. Command line tools do this; run the full scan again and watch whether it repeats.")
                        .verify("dbus-monitor --session --profile \"interface='org.freedesktop.Secret.Service'\""),
                );
                continue;
            };
            let (mut severity, mut why) = judge_caller(ctx.cfg, &p.candidate_names(), p.exe.as_deref().unwrap_or(""));
            // being installed counts for nothing while the program runs foreign code, or when its
            // code cannot be seen
            if p.claimed().is_some() {
                (severity, why) = (Severity::High, "its program file is not the one installed at the path it shows");
            }
            if severity == Severity::Low {
                match p.foreign_code(ctx) {
                    Some(code) if !code.is_empty() => {
                        (severity, why) = (
                            Severity::High,
                            "an installed program that runs code from a place your programs can write to",
                        )
                    }
                    None => {
                        (severity, why) = (
                            Severity::Medium,
                            "an installed program whose code could not be checked (it may have ended)",
                        )
                    }
                    Some(_) => {}
                }
            }
            if severity == Severity::Low {
                normal.insert(p.display_name());
                continue;
            }
            col.push(
                Finding::new(severity, MODULE, "PROC-SECRET-CALL", format!("{} asked the password wallet for secrets", p.display_name()))
                    .pid(p.pid)
.evidence(format!("PID {} UID {} exe={}\ncmdline=\"{}\"\nasked: {}\n{why}", p.pid, p.uid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 300), clip(&asked, 400)))
                    .about([p.subject(ctx)])
                    .description("While the wallet is unlocked, any program in your session can ask it for saved passwords. If you do not know this program, disconnect from the network and change your passwords from another computer.")
                    .verify(Verify::cmd("ps -o pid,user,lstart,cmd -p").arg(p.pid))
                    .verify(Verify::cmd("pstree -asp").arg(p.pid)),
            );
        }
        let who =
            if normal.is_empty() { "none".to_string() } else { normal.into_iter().collect::<Vec<_>>().join(", ") };
        col.note(format!("Password wallet: listened {secs} s to the session of user {uid}; installed programs that asked for secrets: {who}"));
    }
}
