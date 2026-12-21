//! auth_logs: failed and suspicious logins in the system logs.
//!
//! Debian 13 keeps logins in the systemd journal; `/var/log/auth.log` exists when rsyslog is
//! installed. The live system is read through `journalctl` (falling back to the files), only
//! lines from the programs that legitimately write them (see [`super::journal`]); a mounted disk
//! or test root is read from the files.

use super::{journal, Collector, ScanCtx};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::modules::common::{clip, recent_lines};
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MODULE: &str = "auth_logs";

/// The number of failed attempts from one address before a successful login that makes it Critical.
const SUCCESS_AFTER_FAILS: usize = 5;

/// Only failed attempts this close before a login (in seconds) count towards it: typing mistakes
/// spread over weeks do not add up to a guessing run.
const FAIL_WINDOW_SECS: i64 = 3600;

/// The time of an event in seconds relative to now, if its time can be read.
fn seconds(e: &Event) -> Option<i64> {
    let now = clock::wall(clock::now());
    let time = crate::modules::common::log_line_time(&e.time, now)?;
    Some(time.duration_since(now).as_secs())
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    SshFailed,
    SshInvalidUser,
    SshAccepted {
        method: String,
    },
    SudoWrongPassword {
        attempts: usize,
    },
    SudoDenied,
    PkexecDenied,
    PkexecRun {
        command: String,
    },
    /// Administrator rights granted or refused through a desktop password dialog.
    PolkitApproved {
        action: String,
    },
    PolkitFailed {
        action: String,
    },
    SuFailed {
        target: String,
    },
    /// Login on the machine itself: console, desktop login, screen unlock, polkit...
    LocalFailed {
        service: String,
    },
    /// A user or group was created (`user` holds the name).
    Created {
        what: &'static str,
    },
    /// A user was added to a group.
    GroupAdded {
        group: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub time: String,
    pub kind: Kind,
    pub user: String,
    /// Remote address for SSH, empty for local events.
    pub source: String,
    pub line: String,
}

/// Split a syslog or `journalctl -o short-iso` line into (time, program, message). The message is
/// taken only from after the program tag, so text an attacker puts in a user name cannot pose as
/// another log message.
fn split_line(line: &str) -> Option<(String, &str, &str)> {
    let mut rest = line;
    let mut next = || -> Option<&str> {
        rest = rest.trim_start();
        let end = rest.find(' ')?;
        let (tok, tail) = rest.split_at(end);
        rest = tail;
        Some(tok)
    };
    let first = next()?;
    let time = if first.starts_with(|c: char| c.is_ascii_digit()) {
        first.to_string()
    } else {
        let day = next()?;
        let clock = next()?;
        format!("{first} {day} {clock}")
    };
    let _host = next()?;
    let tag = next()?;
    let message = rest.trim_start();
    let program = tag.trim_end_matches(':').split('[').next()?;
    tag.ends_with(':').then_some((time, program, message))
}

/// "invalid user bob from 1.2.3.4 port 22 ssh2" -> ("bob", "1.2.3.4")
fn user_and_source(rest: &str) -> Option<(String, String)> {
    let at = rest.rfind(" from ")?;
    let user = rest[..at].trim_start_matches("invalid user ").trim().to_string();
    let source = rest[at + 6..].split_whitespace().next()?.to_string();
    Some((user, source))
}

/// "key=value" from a PAM message; `user` does not match `ruser`.
fn pam_value(message: &str, key: &str) -> String {
    message
        .split_whitespace()
        .find_map(|t| t.strip_prefix(key).and_then(|t| t.strip_prefix('=')))
        .unwrap_or("")
        .to_string()
}

pub fn parse_line(line: &str) -> Option<Event> {
    let (time, program, message) = split_line(line)?;
    let event = |kind: Kind, user: String, source: String| {
        Some(Event { time: time.clone(), kind, user, source, line: line.to_string() })
    };

    if program.starts_with("sshd") {
        for method in ["password", "publickey", "keyboard-interactive/pam"] {
            if let Some(rest) = message.strip_prefix(&format!("Failed {method} for ")) {
                let (user, source) = user_and_source(rest)?;
                return event(Kind::SshFailed, user, source);
            }
        }
        if let Some(rest) = message.strip_prefix("Invalid user ") {
            let (user, source) = user_and_source(rest)?;
            return event(Kind::SshInvalidUser, user, source);
        }
        if let Some(rest) = message.strip_prefix("Accepted ") {
            let (method, rest) = rest.split_once(" for ")?;
            let (user, source) = user_and_source(rest)?;
            return event(Kind::SshAccepted { method: method.to_string() }, user, source);
        }
        return None;
    }
    if program == "sudo" {
        if let Some((user, detail)) = message.split_once(" : ") {
            let user = user.trim().to_string();
            if let Some(at) = detail.find(" incorrect password attempt") {
                let attempts = detail[..at].split_whitespace().last().and_then(|n| n.parse().ok()).unwrap_or(1);
                return event(Kind::SudoWrongPassword { attempts }, user, String::new());
            }
            if detail.starts_with("user NOT in sudoers") || detail.starts_with("command not allowed") {
                return event(Kind::SudoDenied, user, String::new());
            }
        }
        return None;
    }
    if program == "su" {
        if let Some(rest) = message.strip_prefix("FAILED SU (to ") {
            let (target, rest) = rest.split_once(") ")?;
            let user = rest.split_whitespace().next()?.to_string();
            return event(Kind::SuFailed { target: target.to_string() }, user, String::new());
        }
        return None;
    }
    if program == "useradd" {
        if let Some(rest) = message.strip_prefix("new user: name=") {
            let name = rest.split(',').next().unwrap_or("").to_string();
            return event(Kind::Created { what: "user" }, name, String::new());
        }
    }
    if program == "groupadd" {
        if let Some(rest) = message.strip_prefix("new group: name=") {
            let name = rest.split(',').next().unwrap_or("").to_string();
            return event(Kind::Created { what: "group" }, name, String::new());
        }
    }
    // usermod: "add 'bob' to group 'sudo'"; gpasswd: "user bob added by root to group sudo"
    if program == "usermod" {
        if let Some(rest) = message.strip_prefix("add '") {
            let (user, rest) = rest.split_once("' to group '")?;
            let group = rest.trim_end_matches('\'').to_string();
            return event(Kind::GroupAdded { group }, user.to_string(), String::new());
        }
    }
    if program == "gpasswd" {
        if let Some(rest) = message.strip_prefix("user ") {
            let (user, rest) = rest.split_once(" added by ")?;
            let group = rest.split(" to group ").nth(1)?.to_string();
            return event(Kind::GroupAdded { group }, user.to_string(), String::new());
        }
    }
    // "bob : Error executing command as another user: Not authorized [USER=root] [COMMAND=...]"
    if program == "pkexec" {
        let (user, detail) = message.split_once(": ")?;
        if detail.starts_with("Error executing command as another user: Not authorized") {
            return event(Kind::PkexecDenied, user.trim().to_string(), String::new());
        }
        if let Some((_, command)) = detail.split_once("[COMMAND=").filter(|_| detail.starts_with("Executing command")) {
            return event(
                Kind::PkexecRun { command: command.trim_end_matches(']').to_string() },
                user.trim().to_string(),
                String::new(),
            );
        }
        return None;
    }
    // "Operator of unix-session:2 successfully authenticated as unix-user:root to gain ONE-SHOT
    // authorization for action a.b.c for ... (owned by unix-user:bob)"
    if program == "polkitd" && message.starts_with("Operator of ") {
        let action = message.split_once("for action ")?.1.split_whitespace().next()?.to_string();
        let user = message
            .rsplit_once("owned by unix-user:")
            .map(|(_, u)| u.trim_end_matches(')').to_string())
            .unwrap_or_default();
        if message.contains("successfully authenticated") {
            return event(Kind::PolkitApproved { action }, user, String::new());
        }
        if message.contains("FAILED to authenticate") {
            return event(Kind::PolkitFailed { action }, user, String::new());
        }
        return None;
    }
    // other logins (console, desktop, screen unlock, polkit) are logged through PAM
    if let Some(rest) = message.strip_prefix("pam_unix(") {
        let (service, detail) = rest.split_once(':')?;
        if detail.contains("authentication failure") && !["sshd", "sudo", "sudo-i", "su", "su-l"].contains(&service) {
            let user = pam_value(detail, "user");
            let user = if user.is_empty() { pam_value(detail, "ruser") } else { user };
            return event(Kind::LocalFailed { service: service.to_string() }, user, pam_value(detail, "rhost"));
        }
    }
    None
}

/// The maximum number of lines read per group of senders in the journal.
const LINES_PER_GROUP: usize = 300_000;
/// The maximum number of newest lines from any sender searched for lines that are not counted.
const OTHER_LINES: usize = 20_000;

/// The log lines to judge.
pub struct Logs {
    pub lines: Vec<String>,
    /// Journal lines that look like login messages but come from another program.
    pub unconfirmed: Vec<(String, String)>,
    /// Read from `auth.log`, which does not record which program wrote a line.
    pub from_files: bool,
}

/// The journal of the live system, only lines from the programs that legitimately write them.
/// `None` when there is no journal to read.
fn read_journal(ctx: &ScanCtx, col: &mut Collector) -> Option<Logs> {
    let journalctl = crate::external_tools::find_binary("journalctl")?;
    journal_logs(ctx.cfg.log_days.max(1), col, &|args| crate::external_tools::run_capture(&journalctl, args, 120))
}

/// [`read_journal`] with the way `journalctl` is run given: `run(arguments)`. A query that fails
/// (it ends with an error, it is cut short, stopped, or its output cannot be read) is a gap that
/// names the group of senders it was for, and the journal is not said to have been read. When no
/// query of the senders worked, `None`: the log files are used instead.
pub fn journal_logs(
    days: u32,
    col: &mut Collector,
    run: &dyn Fn(&[&str]) -> Result<crate::external_tools::CmdOutput, crate::error::ScanError>,
) -> Option<Logs> {
    let since = format!("--since=-{days}days");
    let gaps_before = col.gaps.len();
    // `None`: the query did not give a complete, readable answer (a gap has been made)
    let mut ask = |what: &str, matches: &[String], most: usize| -> Option<Vec<journal::Entry>> {
        let most = most.to_string();
        let mut args = vec![
            "--no-pager",
            "-q",
            // newest first: when the output is too big to keep, the oldest lines are cut, not the newest
            "--reverse",
            "-o",
            "json",
            "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID,_UID,_EXE,_SYSTEMD_UNIT,_HOSTNAME",
            "-n",
            most.as_str(),
            since.as_str(),
        ];
        args.extend(matches.iter().map(|m| m.as_str()));
        let failed = |col: &mut Collector, why: String| {
            col.gap(format!("auth_logs: journal: NOT CHECKED for {what} – {why}"));
            None
        };
        let o = match run(&args) {
            Ok(o) => o,
            Err(e) => return failed(col, format!("journalctl could not run: {e}")),
        };
        if o.timed_out {
            return failed(col, "reading the journal was stopped after 120 s, so lines are missing".into());
        }
        // the newest lines come first, so a cut loses the oldest ones; the last line is cut in the
        // middle and is left out. What was read is used, and the gap says how far back it reaches.
        let cut = o.cut;
        if o.status != Some(0) && !cut {
            return failed(col, format!("journalctl failed: {}", o.reason()));
        }
        let mut entries = Vec::new();
        let mut unreadable = 0usize;
        let lines: Vec<&str> = o.stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        for (at, line) in lines.iter().enumerate() {
            match journal::parse_entry(line) {
                Some(entry) => entries.push(entry),
                None if cut && at + 1 == lines.len() => {}
                None => unreadable += 1,
            }
        }
        if cut {
            let back = entries.iter().map(|e| e.time).min().and_then(|t| jiff::Timestamp::from_microsecond(t).ok());
            let reaches = back.map_or("not even one whole line".to_string(), |t| {
                format!("back to {}", crate::clock::local(t, crate::clock::STAMP))
            });
            col.gap(format!(
                "auth_logs: journal: only the newest lines of {what} were read – journalctl wrote more than the scanner reads, and what was read reaches {reaches}; older lines are NOT CHECKED"
            ));
            if entries.is_empty() {
                return None;
            }
        }
        if unreadable > 0 {
            return failed(col, format!("{unreadable} line(s) of the journal's answer could not be read"));
        }
        Some(entries)
    };
    let others = ask("any sender", &journal::any_sender(), OTHER_LINES)?;
    if others.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    let mut full = Vec::new();
    let (mut worked, mut failed_groups) = (0usize, 0usize);
    for (name, matches) in journal::queries() {
        let Some(found) = ask(name, &matches, LINES_PER_GROUP) else {
            failed_groups += 1;
            continue;
        };
        worked += 1;
        if found.len() >= LINES_PER_GROUP {
            full.push(name);
        }
        entries.extend(found.into_iter().filter(journal::from_real_source));
    }
    if worked == 0 {
        // nothing of the senders was read: the files are looked at instead
        return None;
    }
    for name in full {
        col.note(format!("auth_logs: only the newest {LINES_PER_GROUP} journal lines of {name} were read"));
    }
    // root's sudo lines are in two groups
    let mut seen = HashSet::new();
    entries.retain(|e| seen.insert(e.cursor.clone()));
    entries.sort_by_key(|e| e.time);
    let unconfirmed = others
        .iter()
        .filter(|e| !journal::from_real_source(e))
        .map(|e| (journal::to_line(e), e.exe.clone()))
        .filter(|(line, _)| parse_line(line).is_some())
        .collect();
    // said only when nothing was left out: a gap says what was not read
    if failed_groups == 0 && col.gaps.len() == gaps_before {
        col.note(format!(
            "auth_logs: read the journal for the last {days} days (only lines from the programs that write them)"
        ));
    }
    Some(Logs { lines: entries.iter().map(journal::to_line).collect(), unconfirmed, from_files: false })
}

/// Read the log lines: the journal on the live system, otherwise the auth.log files.
fn read_logs(ctx: &ScanCtx, col: &mut Collector) -> Logs {
    if ctx.sys.is_live() {
        if let Some(logs) = read_journal(ctx, col) {
            return logs;
        }
    }
    // the rotated file first, so that the events stay in chronological order
    // each file is one text that the lines borrow from: no copy of the bytes, none of the lines
    let mut texts: Vec<String> = Vec::new();
    let mut used = Vec::new();
    for path in ["/var/log/auth.log.1", "/var/log/auth.log"] {
        // the newest lines are at the end
        match ctx.sys.read_tail(path, LARGE_READ).map(|bytes| {
            // the bytes become the text as they are when they are valid UTF-8 (they nearly always are)
            String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        }) {
            Ok(text) => {
                texts.push(text);
                used.push(path);
            }
            Err(e) if e.is_permission_denied() => col.gap(format!("auth_logs: {path} could not be read (needs root)")),
            Err(_) => {}
        }
    }
    let days = ctx.cfg.log_days.max(1);
    if used.is_empty() {
        col.note("auth_logs: no login log could be read (journal empty or unreadable and no /var/log/auth.log) – run as root");
    } else {
        col.note(format!("auth_logs: read {} (last {days} days)", used.join(" and ")));
    }
    let recent: Vec<String> = recent_lines(texts.iter().flat_map(|t| t.lines()).collect(), days, ctx.sys.is_live())
        .into_iter()
        .map(|l| l.to_string())
        .collect();
    Logs { lines: recent, unconfirmed: Vec::new(), from_files: !used.is_empty() }
}

/// Is this log line about the scanner's own administrator helper: the polkit action
/// `org.scanner.helper.*` or one of its wrappers `/usr/libexec/scanner/scan-helper-*`?
pub fn is_the_scanners_own(line: &str) -> bool {
    line.contains("org.scanner.helper.") || line.contains("/usr/libexec/scanner/scan-helper-")
}

/// Login-like lines written by some other program: shown, never counted.
pub fn unconfirmed_lines(lines: &[(String, String)], col: &mut Collector) {
    if lines.is_empty() {
        return;
    }
    let shown: Vec<String> = lines
        .iter()
        .rev()
        .take(10)
        .rev()
        .map(|(line, exe)| {
            format!(
                "{}\n   sent by: {}",
                clip(line, 220),
                if exe.is_empty() { "a program that had already exited" } else { exe }
            )
        })
        .collect();
    col.push(
        Finding::new(Severity::Low, MODULE, "AUTH-LOG-UNCONFIRMED", format!("{} login message(s) in the journal are not from the program that writes them", lines.len()))
            .about(lines.iter().map(|(_, exe)| if exe.is_empty() { format!("a program that had already exited {}", crate::finding::UNKNOWN) } else { exe.clone() }))
            .evidence(shown.join("\n"))
            .description("They look like logins or refused passwords, but the journal does not show that the right program sent them, so they are not counted in any other finding. Any program can write such lines (for example with logger) to raise false alarms; a real program that exits at once can also end up here.")
            .verify("sudo journalctl --since=-28days -o verbose SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 | less   # compare _EXE and _UID"),
    );
}

/// The KDE lock screen asks for a password and listens to the fingerprint reader (or smart card) at
/// the same time. When the fingerprint unlocks, the pending password check is cancelled and logs
/// "authentication failure". Returns the indices of those lines: a failure of service "kde" within
/// 3 seconds of a "kde-fingerprint" or "kde-smartcard" success in the same process.
pub fn closed_password_boxes(lines: &[String]) -> HashSet<usize> {
    // (the process from "kscreenlocker_greet[91820]:", the time in seconds)
    let stamp = |line: &str| {
        let process =
            line.split_whitespace().find(|w| w.starts_with("kscreenlocker") && w.ends_with("]:"))?.to_string();
        let (time, _) = clock::parse_iso(line.split_whitespace().next()?)?;
        Some((process, time.as_second()))
    };
    let mut unlocked: HashMap<String, Vec<i64>> = HashMap::new();
    for line in lines {
        let other = line.contains("(kde-fingerprint:setcred)") || line.contains("(kde-smartcard:setcred)");
        if let Some((process, time)) = other.then(|| stamp(line)).flatten() {
            unlocked.entry(process).or_default().push(time);
        }
    }
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("pam_unix(kde:auth): authentication failure"))
        .filter(|(_, line)| {
            stamp(line)
                .map(|(p, t)| unlocked.get(&p).map(|times| times.iter().any(|u| (t - u).abs() <= 3)).unwrap_or(false))
                .unwrap_or(false)
        })
        .map(|(i, _)| i)
        .collect()
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.privileged {
        col.note("auth_logs: without root only your own log messages may be visible");
    }
    let logs = read_logs(ctx, col);
    let closed = closed_password_boxes(&logs.lines);
    if !closed.is_empty() {
        col.note(format!("auth_logs: {} lock screen \"failure(s)\" are not counted: they are the password box closing after a fingerprint or smart card unlock", closed.len()));
    }
    let events: Vec<Event> =
        logs.lines.iter().enumerate().filter(|(i, _)| !closed.contains(i)).filter_map(|(_, l)| parse_line(l)).collect();
    let before = col.findings.len();
    evaluate(&events, ctx.cfg.login_fail_threshold.max(1), col);
    if logs.from_files {
        col.note("auth_logs: auth.log does not record which program wrote a line; any local user can add lines (logger), so these findings can be forged");
        for finding in col.findings.iter_mut().skip(before) {
            finding
                .description
                .push_str(" Read from auth.log, where any local user can write such lines: they may be forged.");
        }
    }
    unconfirmed_lines(&logs.unconfirmed, col);
}

/// "12 attempts, first ... last ..." plus the latest log lines.
fn describe_events(events: &[&Event], attempts: usize) -> String {
    let first = events.first().map(|e| e.time.as_str()).unwrap_or("?");
    let last = events.last().map(|e| e.time.as_str()).unwrap_or("?");
    let mut users: Vec<&str> = events.iter().map(|e| e.user.as_str()).filter(|u| !u.is_empty()).collect();
    users.sort();
    users.dedup();
    let shown: Vec<&str> = users.iter().take(15).copied().collect();
    let more = if users.len() > 15 { format!(" (+{} more)", users.len() - 15) } else { String::new() };
    let latest: Vec<String> = events.iter().rev().take(3).rev().map(|e| clip(&e.line, 220)).collect();
    // pressing Enter at an empty login prompt leaves no name
    let names = if shown.is_empty() { "(none given)".to_string() } else { clip(&shown.join(", "), 300) };
    format!(
        "{attempts} attempt(s) between {first} and {last}\nuser names: {names}{more}\nlatest:\n{}",
        latest.join("\n")
    )
}

fn level(count: usize, threshold: usize) -> Severity {
    if count >= threshold {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// What a PAM service name means on a desktop.
pub fn service_name(service: &str) -> String {
    let name = match service {
        "sddm" | "sddm-greeter" => "the login screen (SDDM)",
        "gdm-password" | "gdm" => "the login screen or screen lock (GNOME)",
        "lightdm" => "the login screen (LightDM)",
        "kde" | "kscreenlocker" => "the screen lock (KDE)",
        "xscreensaver" | "cinnamon-screensaver" | "mate-screensaver" | "i3lock" | "swaylock" => "the screen lock",
        "login" => "a text console",
        "polkit-1" => "a password dialog (polkit)",
        "xrdp-sesman" => "remote desktop",
        other => return other.to_string(),
    };
    format!("{name}, service {service}")
}

/// What was done with administrator rights from the desktop (pkexec and polkit dialogs).
fn administrator_actions(events: &[Event], col: &mut Collector) {
    let mut done: Vec<String> = Vec::new();
    let mut odd = false;
    for e in events {
        match &e.kind {
            Kind::PkexecRun { command } => {
                let program = command.split_whitespace().next().unwrap_or("");
                let strange = ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/"].iter().any(|p| program.starts_with(p));
                odd |= strange;
                done.push(format!(
                    "{} {} ran {}{}",
                    e.time,
                    e.user,
                    clip(command, 160),
                    if strange { "  ← from an unusual place" } else { "" }
                ));
            }
            Kind::PolkitApproved { action } => done.push(format!("{} {} approved {action}", e.time, e.user)),
            _ => {}
        }
    }
    if done.is_empty() {
        return;
    }
    let total = done.len();
    // what was done, without when and how often
    let about: Vec<String> =
        done.iter().map(|line| line.split_once(' ').map_or(line.as_str(), |(_, what)| what).to_string()).collect();
    // the unusual ones first, then the newest
    done.reverse();
    done.sort_by_key(|l| !l.ends_with("unusual place"));
    done.truncate(20);
    col.push(
        Finding::new(if odd { Severity::Medium } else { Severity::Low }, MODULE, "AUTH-ADMIN-ACTIONS", "Administrator rights used from the desktop")
            .evidence(format!("{total} in the period, for example:\n{}", done.join("\n")))
            .about(about)
            .description("Programs run with pkexec and approvals in password dialogs. Installing software and changing settings looks like this; anything you did not do yourself is a warning.")
            .verify("sudo journalctl -t pkexec -t polkitd --since=-28days"),
    );
}

/// Successful logins from an internet address.
fn public_logins(source: &str, list: &[&Event], col: &mut Collector, journal: &dyn Fn(&str) -> Verify) {
    if !source.parse().map(|ip| super::netwatch::is_public(&ip)).unwrap_or(false) {
        return;
    }
    let accepted: Vec<(&Event, &str)> = list
        .iter()
        .filter_map(|e| match &e.kind {
            Kind::SshAccepted { method } => Some((*e, method.as_str())),
            _ => None,
        })
        .collect();
    let Some((last, _)) = accepted.last() else { return };
    let mut who: Vec<String> = accepted.iter().map(|(e, method)| format!("{} ({method})", e.user)).collect();
    who.sort();
    who.dedup();
    // a password can be guessed or stolen; a key cannot be guessed
    let password = accepted.iter().any(|(_, m)| *m != "publickey");
    col.push(
        Finding::new(if password { Severity::Medium } else { Severity::Low }, MODULE, "AUTH-SSH-PUBLIC", format!("SSH login from the internet: {source}"))
            .evidence(format!("{} login(s): {}\nlatest: {}", accepted.len(), clip(&who.join(", "), 300), clip(&last.line, 300)))
            .about(who.iter().map(|who| format!("{who} from {source}")))
            .description("Someone logged in to this machine from an address on the internet. Check that it was you. If SSH does not need to be reachable from outside, close the port in the router or firewall.")
            .verify(journal(source))
            .verify("sudo journalctl -t sshd -t sshd-session | grep Accepted | tail -40"),
    );
}

/// Turn the events into findings.
pub fn evaluate(events: &[Event], threshold: usize, col: &mut Collector) {
    // sshd logs as root; _UID=0 excludes lines other programs wrote under its name
    let journal = |filter: &str| {
        Verify::cmd("sudo journalctl --since=-28days _UID=0 SYSLOG_FACILITY=4 SYSLOG_FACILITY=10")
            .pipe(Verify::cmd("grep -F --").arg(filter))
    };

    // SSH, per source address, in chronological order
    let mut by_source: BTreeMap<&str, Vec<&Event>> = BTreeMap::new();
    for e in
        events.iter().filter(|e| matches!(e.kind, Kind::SshFailed | Kind::SshInvalidUser | Kind::SshAccepted { .. }))
    {
        by_source.entry(e.source.as_str()).or_default().push(e);
    }
    let mut few: Vec<(usize, &str, Vec<&Event>)> = Vec::new();
    let mut many: Vec<(usize, &str, Vec<&Event>)> = Vec::new();
    for (source, list) in &by_source {
        let (mut failed, mut invalid) = (0usize, 0usize);
        // the failures since the last login from this address: (time, was it a bad user name)
        let mut since_login: Vec<(Option<i64>, bool)> = Vec::new();
        let mut successes: Vec<(&Event, usize)> = Vec::new();
        for e in list {
            match &e.kind {
                Kind::SshFailed => {
                    failed += 1;
                    since_login.push((seconds(e), false));
                }
                Kind::SshInvalidUser => {
                    invalid += 1;
                    since_login.push((seconds(e), true));
                }
                Kind::SshAccepted { method } => {
                    // only the failures in the hour before this login count, and none from before
                    // an earlier login from the same address
                    let at = seconds(e);
                    let near = |t: &Option<i64>| match (t, at) {
                        (Some(t), Some(at)) => *t <= at && at - *t <= FAIL_WINDOW_SECS,
                        _ => true,
                    };
                    let bad_password = since_login.iter().filter(|(t, bad_user)| !bad_user && near(t)).count();
                    let bad_user = since_login.iter().filter(|(t, bad_user)| *bad_user && near(t)).count();
                    let before = bad_password.max(bad_user);
                    if before >= SUCCESS_AFTER_FAILS {
                        successes.push((e, before));
                    }
                    since_login.clear();
                    if e.user == "root" && method == "password" {
                        col.push(
                            Finding::new(Severity::High, MODULE, "AUTH-SSH-ROOT-PASSWORD", format!("root logged in over SSH with a password from {source}"))
                                .evidence(clip(&e.line, 300))
                                .about([format!("root with a password from {source} at {}", e.time)])
                                .description("Someone logged in as root with a password over the network. If that was not you, the password is known to someone else. Use SSH keys and keep PermitRootLogin at prohibit-password.")
                                .verify(journal(source))
                                .verify("sudo journalctl -t sshd -t sshd-session | grep Accepted | tail -40"),
                        );
                    }
                }
                _ => {}
            }
        }
        for (e, before) in successes {
            col.push(
                Finding::new(Severity::Critical, MODULE, "AUTH-SSH-SUCCESS-AFTER-FAIL", format!("SSH login by {} succeeded after many failed attempts from {source}", e.user))
                    .evidence(format!("{before} failed attempt(s) in the hour before this login by {}:\n{}", e.user, clip(&e.line, 300)))
                    .about([format!("{} from {source} at {}", e.user, e.time)])
                    .description("An address that kept guessing eventually got in. Unless this was you mistyping, treat the account as taken over: change the password, check authorized_keys, and look at what the session did.")
                    .verify(journal(source))
                    .verify("sudo journalctl -t sshd -t sshd-session | grep Accepted | tail -40")
                    .verify(Verify::cmd("sudo grep -rn . /root/.ssh/authorized_keys").arg(format!("/home/{}/.ssh/authorized_keys", e.user))),
            );
        }
        public_logins(source, list, col, &journal);
        let failures: Vec<&Event> =
            list.iter().copied().filter(|e| !matches!(e.kind, Kind::SshAccepted { .. })).collect();
        let attempts = failed.max(invalid);
        if attempts >= threshold {
            many.push((attempts, source, failures));
        } else if attempts > 0 {
            few.push((attempts, source, failures));
        }
    }
    many.sort_by_key(|m| std::cmp::Reverse(m.0));
    let hidden = many.len().saturating_sub(20);
    for (attempts, source, list) in many.iter().take(20) {
        col.push(
            Finding::new(Severity::Medium, MODULE, "AUTH-SSH-BRUTEFORCE", format!("Many failed SSH logins from {source}"))
                .evidence(describe_events(list, *attempts))
                .description("Somebody is guessing passwords against SSH. This is common for machines reachable from the internet and harmless as long as no guess succeeds. Protect yourself with key-only login (PasswordAuthentication no), fail2ban or a firewall.")
                .verify(journal(source))
                .verify("sshd -T | grep -Ei 'passwordauthentication|permitrootlogin|maxauthtries'"),
        );
    }
    if hidden > 0 {
        // the same rule and level, with every address left out as a subject
        let rest: Vec<&str> = many.iter().skip(20).map(|m| m.1).collect();
        col.push(
            Finding::new(Severity::Medium, MODULE, "AUTH-SSH-BRUTEFORCE", format!("Many failed SSH logins from {hidden} more addresses: not listed one by one"))
                .evidence(format!(
                    "{}{}",
                    rest.iter().take(30).copied().collect::<Vec<_>>().join("\n"),
                    if rest.len() > 30 { format!("\n… and {} more", rest.len() - 30) } else { String::new() }
                ))
                .about(rest.iter())
                .description("The 20 addresses with most attempts are listed one by one; these are the rest. Somebody is guessing passwords against SSH. Protect yourself with key-only login (PasswordAuthentication no), fail2ban or a firewall."),
        );
    }
    if !few.is_empty() {
        let lines: Vec<String> = few
            .iter()
            .take(30)
            .map(|(n, source, list)| {
                format!(
                    "{source}: {n} attempt(s), last {} ({})",
                    list.last().map(|e| e.time.as_str()).unwrap_or("?"),
                    list.last().map(|e| e.user.as_str()).unwrap_or("?")
                )
            })
            .collect();
        col.push(
            Finding::new(Severity::Low, MODULE, "AUTH-SSH-FAILED", "Failed SSH logins")
                .evidence(lines.join("\n"))
                .about(few.iter().map(|(_, source, _)| source.to_string()))
                .description(
                    "A few wrong passwords or user names over SSH – often a typing mistake or a passing scanner.",
                )
                .verify(
                    "sudo journalctl _UID=0 -t sshd -t sshd-session --since=-28days | grep -E 'Failed|Invalid user'",
                ),
        );
    }
    let mut unknown: BTreeMap<&str, usize> = BTreeMap::new();
    for e in events.iter().filter(|e| e.kind == Kind::SshInvalidUser) {
        *unknown.entry(e.user.as_str()).or_default() += 1;
    }
    if !unknown.is_empty() {
        let total: usize = unknown.values().sum();
        let mut names: Vec<(&&str, &usize)> = unknown.iter().collect();
        names.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let lines: Vec<String> =
            names.iter().take(30).map(|(u, n)| format!("{}: {n}", if u.is_empty() { "(empty)" } else { u })).collect();
        col.push(
            Finding::new(level(total, threshold), MODULE, "AUTH-SSH-INVALID-USER", "SSH logins with user names that do not exist")
                .evidence(format!("{total} attempt(s), {} different name(s):\n{}", unknown.len(), clip(&lines.join("\n"), 900)))
                .about(unknown.keys())
                .description("Attempts with made-up user names (admin, test, oracle …) are typical of automated scanners trying to break in.")
                .verify("sudo journalctl _UID=0 -t sshd -t sshd-session --since=-28days | grep 'Invalid user'"),
        );
    }

    // new accounts and group memberships
    for e in events {
        match &e.kind {
            Kind::Created { what: "user" } => col.push(
                Finding::new(Severity::Low, MODULE, "AUTH-NEW-USER", format!("A user account was created: {}", e.user))
                    .evidence(clip(&e.line, 300))
                    .description("Packages create system accounts when they are installed. If you did not add this account, find out who did.")
                    .verify(Verify::cmd("getent passwd").arg(&e.user))
                    .verify("sudo journalctl _UID=0 -t useradd --since=-28days"),
            ),
            Kind::GroupAdded { group } if crate::modules::persistence::extra::PRIVILEGED_GROUPS.contains(&group.as_str()) => col.push(
                Finding::new(Severity::Medium, MODULE, "AUTH-GROUP-ADD", format!("{} was added to the powerful group {group}", e.user))
                    .evidence(clip(&e.line, 300))
                    .description("Members of this group have root or near-root power. Make sure this was intended.")
                    .verify(Verify::cmd("id").arg(&e.user))
                    .verify("sudo journalctl -t usermod -t gpasswd --since=-28days -o verbose   # check _UID and _EXE"),
            ),
            _ => {}
        }
    }

    administrator_actions(events, col);

    // local events, grouped per rule and user
    let mut groups: BTreeMap<(&str, String), (usize, Vec<&Event>)> = BTreeMap::new();
    for e in events {
        let (rule, who, n) = match &e.kind {
            Kind::SudoWrongPassword { attempts } => ("AUTH-SUDO-FAILED", e.user.clone(), *attempts),
            Kind::SudoDenied => ("AUTH-SUDO-DENIED", e.user.clone(), 1),
            Kind::PkexecDenied => ("AUTH-PKEXEC-DENIED", e.user.clone(), 1),
            Kind::PolkitFailed { .. } => ("AUTH-POLKIT-FAILED", e.user.clone(), 1),
            Kind::SuFailed { target } => ("AUTH-SU-FAILED", format!("{} → {target}", e.user), 1),
            Kind::LocalFailed { service } => (
                "AUTH-LOCAL-FAILED",
                format!("{} ({service})", if e.user.is_empty() { "unknown user" } else { &e.user }),
                1,
            ),
            _ => continue,
        };
        let g = groups.entry((rule, who)).or_default();
        g.0 += n;
        g.1.push(e);
    }
    for ((rule, who), (count, list)) in groups {
        let (severity, title, text, check) = match rule {
            "AUTH-SUDO-FAILED" => (level(count, threshold), format!("Wrong sudo password: {who}"), "Wrong passwords for sudo. Usually typing mistakes; many of them can mean someone with access to the account is guessing.", "sudo journalctl _EXE=/usr/bin/sudo --since=-28days | grep 'incorrect password'"),
            "AUTH-SUDO-DENIED" => (Severity::Medium, format!("sudo refused: {who}"), "This account tried to run something as root without being allowed to. Make sure you know why.", "sudo journalctl _EXE=/usr/bin/sudo --since=-28days | grep -E 'NOT in sudoers|not allowed'"),
            "AUTH-SU-FAILED" => (level(count, threshold), format!("Failed su: {who}"), "A wrong password when switching user with su.", "sudo journalctl _EXE=/usr/bin/su --since=-28days"),
            "AUTH-POLKIT-FAILED" => (level(count, threshold), format!("Wrong password in an administrator dialog: {who}"), "Somebody tried to get administrator rights through a password dialog (polkit) and failed. Many tries, or tries while you were away, deserve a look.", "sudo journalctl _SYSTEMD_UNIT=polkit.service --since=-28days | grep FAILED"),
            "AUTH-PKEXEC-DENIED" => (level(count, threshold), format!("pkexec refused: {who}"),"A program asked to run something as root through pkexec (polkit) and was refused. Make sure you know what asked.", "sudo journalctl -t pkexec --since=-28days"),
            _ => (level(count, threshold), format!("Failed logins on this computer: {who}"), "Wrong passwords at the console, desktop login, screen lock or a password dialog. Usually typing mistakes; many in a row, or at times you were away, deserve a look.", "sudo journalctl --since=-28days SYSLOG_FACILITY=10 | grep 'authentication failure'"),
        };
        // the scanner's own administrator dialogs (a cancelled one, a wrong password in one) are shown, and say
        // that they are the scanner's: someone new to this is not frightened by their own
        let own = list.iter().filter(|e| is_the_scanners_own(&e.line)).count();
        let (title, text) = if own > 0 && matches!(rule, "AUTH-POLKIT-FAILED" | "AUTH-PKEXEC-DENIED") {
            let all = own == list.len();
            (
                format!("{title} ({} the scanner's own)", if all { "all of them" } else { "some of them" }),
                format!(
                    "{} {text}",
                    if all {
                        "These were the scanner's own administrator dialogs (the action org.scanner.helper.scan or org.scanner.helper.change, started through /usr/libexec/scanner/scan-helper-*): a dialog that was cancelled or a password typed wrong there, by someone using the scanner's window."
                    } else {
                        "Some of these were the scanner's own administrator dialogs (org.scanner.helper.* or /usr/libexec/scanner/scan-helper-*): a cancelled dialog or a wrong password there, by someone using the scanner's window; the others are not."
                    }
                ),
            )
        } else {
            (title, text.to_string())
        };
        let mut evidence = describe_events(&list, count);
        if let Some(Kind::LocalFailed { service }) = list.first().map(|e| &e.kind) {
            evidence = format!("where: {}\n{evidence}", service_name(service));
        }
        col.push(Finding::new(severity, MODULE, rule, title).evidence(evidence).description(&text).verify(check));
    }
}
