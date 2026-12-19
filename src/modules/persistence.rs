//! persistence: how an attacker can survive a reboot.
//!
//! * systemd units and timers (system and user)
//! * cron (/etc/crontab, /etc/cron.d, /etc/cron.*, /var/spool/cron/crontabs) and at
//! * /etc/rc.local and /etc/ld.so.preload
//! * SSH: authorized_keys and sshd_config ([`ssh`])
//! * PAM, shell files, autostart, accounts and sudo ([`system`])
//!
//! Every file that controls persistence is hashed (SHA-256) into the inventory, so that a baseline
//! can show what changed.

pub mod apt;
pub mod editors;
pub mod extra;
pub mod history;
pub mod hooks;
pub mod keys;
pub mod packages;
pub mod pycode;
pub mod python;
pub mod rules;
pub mod ssh;
pub mod startup;
pub mod system;
pub mod udev_command;

use super::common::{
    analyze_command, analyze_user_command, clip, max_severity, mode_string, reasons, writable_by_others, CmdIssue,
};
use super::{Collector, ScanCtx};
use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::procinfo::Account;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub use ssh::{parse_authorized_key, AuthKey};
pub use system::{pam_lines, parse_pam_line};

pub const MODULE: &str = "persistence";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnitSummary {
    pub name: String,
    pub path: String,
    /// "system" or "user"
    pub scope: String,
    pub enabled: bool,
    pub active: Option<bool>,
    /// Created locally (in /etc or a home folder) rather than by a package.
    pub local: bool,
    pub exec: Vec<String>,
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let accounts = &ctx.accounts;
    if accounts.is_empty() {
        col.gap("/etc/passwd could not be read – per-user checks will be incomplete");
    }
    let homes = home_dirs(ctx, accounts);

    check_systemd(ctx, col, &homes);
    check_cron(ctx, col);
    check_rc_local(ctx, col);
    check_ld_preload(ctx, col);
    check_ld_conf(ctx, col);
    let akf = ssh::check_sshd_config(ctx, col);
    ssh::check_authorized_keys(ctx, col, &homes, &akf);
    system::check_pam(ctx, col);
    system::check_shell_files(ctx, col, &homes);
    system::check_accounts(ctx, col, accounts);
    extra::check_udev(ctx, col);
    extra::check_keys_and_certificates(ctx, col);
    rules::check_machine_rules(ctx, col, &homes);
    apt::check_apt(ctx, col);
    hooks::check_hooks(ctx, col, &homes);
    keys::check_keys(ctx, col, &homes);
    python::check_python(ctx, col, &homes);
    startup::check_startup(ctx, col, &homes);
    editors::check_editors(ctx, col, &homes);
    packages::check_packages(ctx, col);
    record_system_files(ctx, col);
    history::check_histories(ctx, col, &homes);
    system::check_duplicate_ids(ctx, col, accounts);
    col.inventory.accounts = extra::collect_accounts(ctx, accounts);
}

/// (user name, uid, home folder) for root, normal users, folders under /home, and service accounts
/// that have a .ssh folder. The uid is u32::MAX when the account is not in passwd.
pub(crate) fn home_dirs(ctx: &ScanCtx, accounts: &[Account]) -> Vec<(String, u32, String)> {
    let mut out: Vec<(String, u32, String)> = Vec::new();
    let mut seen = HashSet::new();
    for a in accounts {
        if a.home.is_empty() || a.home == "/" || a.home == "/nonexistent" {
            continue;
        }
        let wanted =
            a.uid == 0 || a.uid >= 1000 || a.home.starts_with("/home/") || ctx.sys.exists(format!("{}/.ssh", a.home));
        if wanted && ctx.sys.exists(&a.home) && seen.insert(a.home.clone()) {
            out.push((a.name.clone(), a.uid, a.home.clone()));
        }
    }
    if ctx.sys.exists("/root") && seen.insert("/root".into()) {
        out.push(("root".into(), 0, "/root".into()));
    }
    for name in ctx.sys.dir_names("/home") {
        let h = format!("/home/{name}");
        if seen.insert(h.clone()) {
            out.push((name, u32::MAX, h));
        }
    }
    out
}

/// Record files that other modules judge (diversions, kernel module settings, firewall rules). The
/// baseline compares files whenever persistence ran, so they are recorded here: a module left out
/// of one scan must not make them look new or removed in the next.
fn record_system_files(ctx: &ScanCtx, col: &mut Collector) {
    // the last one is run as root by the nightly service, if it exists
    for path in ["/var/lib/dpkg/diversions", "/etc/modules", crate::nightly::ALERT_PROGRAM] {
        record(ctx, col, path);
    }
    for dir in [
        "/etc/modprobe.d",
        "/run/modprobe.d",
        "/usr/local/lib/modprobe.d",
        "/usr/lib/modprobe.d",
        "/etc/modules-load.d",
        "/run/modules-load.d",
        "/usr/local/lib/modules-load.d",
        "/usr/lib/modules-load.d",
        "/etc/firewalld",
        "/etc/firewalld/zones",
        "/etc/firewalld/direct",
    ] {
        for name in listed(ctx, col, dir) {
            record(ctx, col, &format!("{dir}/{name}"));
        }
    }
    for name in ["ufw.conf", "user.rules", "user6.rules", "before.rules", "after.rules"] {
        record(ctx, col, &format!("/etc/ufw/{name}"));
    }
}

/// Record the file's SHA-256 in the inventory (for the baseline).
/// Keep a file's hash for the baseline because of where it is: what a check records by its path.
pub(crate) fn record(ctx: &ScanCtx, col: &mut Collector, abs: &str) {
    record_as(ctx, col, abs, "path");
}

/// Keep a file's hash for the baseline, and why: `path` (see [`record`]), or one of
/// `baseline::RECORDED_KINDS` for a file that is only recorded because something leads to it. A file
/// can have several reasons, and one by its path means that a baseline of an older version had it.
pub(crate) fn record_as(ctx: &ScanCtx, col: &mut Collector, abs: &str, reason: &str) {
    let real = ctx.sys.path(abs);
    if let Ok(m) = ctx.sys.metadata_real(&real) {
        if m.is_file() {
            // always kept: a file that is too large, or cannot be read, is recorded as that, so
            // that it never drops out of the baseline and a change in it is seen
            let content = crate::content::Content::of_file(ctx.sys, &real, HASH_LIMIT);
            // a scan without root cannot read every file, and that says nothing about the file
            if content == crate::content::Content::Unreadable && !ctx.privileged {
                return;
            }
            let size = m.len();
            if size > HASH_LIMIT && !col.inventory.persistence_files.contains_key(abs) {
                col.push(
                    Finding::new(Severity::Medium, MODULE, "PERS-FILE-HUGE", format!("A file that runs at login or start is very large: {abs}"))
                        .path(abs)
.evidence(format!("{abs} is {size} bytes ({} MB); the limit for reading it whole is {} MB", size >> 20, HASH_LIMIT >> 20))
                        .about([abs.to_string()])
                        .description("Settings, scripts and startup files are a few kilobytes. A file this large that something runs automatically may hide code among padding, or be a program in disguise. Only the first part of it is hashed; its size is compared as well.")
                        .verify(Verify::cmd("ls -l").arg(abs))
                        .verify(Verify::cmd("head -c 2000").arg(abs)),
                );
            }
            col.inventory.persistence_files.insert(abs.to_string(), content.encode());
            col.inventory.record_reasons.entry(abs.to_string()).or_default().insert(reason.to_string());
        }
    }
}

/// How much of a persistence file is hashed (a larger one is kept as its size and the hash of its
/// beginning, and reported as `PERS-FILE-HUGE`).
const HASH_LIMIT: u64 = 64 * 1024 * 1024;

pub(crate) fn check_perms(ctx: &ScanCtx, col: &mut Collector, abs: &str, rule: &str, what: &str) {
    if let Ok(m) = ctx.sys.symlink_metadata(abs) {
        if m.file_type().is_symlink() {
            return;
        }
        if writable_by_others(&m) {
            col.push(
                Finding::new(Severity::High, MODULE, rule, format!("{what} can be changed by others than the owner: {abs}"))
                    .path(abs)
.evidence(format!("{abs} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                    .description("The file controls what runs automatically. If the group or everyone can write to it, anyone can add their own commands.")
                    .verify(Verify::cmd("stat").arg(abs)),
            );
        }
    }
}

pub(crate) fn issue_finding(
    rule: &str,
    title: String,
    issues: &[CmdIssue],
    evidence: String,
    base_desc: &str,
) -> Option<Finding> {
    let sev = max_severity(issues)?;
    Some(
        Finding::new(sev, MODULE, rule, title)
            .evidence(evidence)
            .description(format!("{base_desc} Suspicious: {}.", reasons(issues))),
    )
}

fn merge_issues(into: &mut Vec<CmdIssue>, found: Vec<CmdIssue>) {
    for i in found {
        if !into.contains(&i) {
            into.push(i);
        }
    }
}

/// A script that keeps a software source's signing key installed carries the key as base64 text
/// and decodes it; Google Chrome's daily script does, and so do those of browsers built like it.
/// Returns the script without those lines: an OpenPGP public key held in a here-document, the line
/// that decodes only that key into a file, and apt's folders read with
/// `eval $(apt-config shell ...)`. Everything else is judged as it is.
pub fn without_key_installation(script: &str) -> String {
    let lines: Vec<&str> = script.lines().collect();
    let mut keep: Vec<&str> = lines.clone();
    let mut keys: Vec<&str> = Vec::new();
    let base64 = |l: &str| l.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    for (start, line) in lines.iter().enumerate() {
        // NAME=$(cat <<TAG ... TAG
        let Some((name, tag)) = line.trim().split_once("=$(cat <<") else { continue };
        let tag = tag.trim_start_matches('-').trim().trim_matches(['\'', '"']);
        let Some(length) = lines[start + 1..].iter().position(|l| l.trim() == tag) else { continue };
        let body = &lines[start + 1..start + 1 + length];
        let text: Vec<&str> = body
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with("-----") && !l.starts_with("Version:"))
            .collect();
        // how a public key starts, in base64
        let key =
            text.first().is_some_and(|first| ["mQ", "mD", "xs", "xj"].iter().any(|start| first.starts_with(start)))
                && text.iter().all(|l| base64(l));
        if key {
            keys.push(name);
            keep[start + 1..start + 1 + length].fill("");
        }
    }
    for line in keep.iter_mut() {
        let t = line.trim();
        let decodes_a_key = keys.iter().any(|name| {
            [format!("echo \"${name}\" | base64 "), format!("echo \"${{{name}}}\" | base64 ")].iter().any(|start| {
                t.strip_prefix(start.as_str())
                    .and_then(|rest| rest.strip_prefix("-d >").or_else(|| rest.strip_prefix("--decode >")))
                    // into one file and nothing more
                    .is_some_and(|target| {
                        !target.contains(['|', ';', '&', '`', '(', '<']) && target.split_whitespace().count() == 1
                    })
            })
        });
        let asks_apt = t
            .strip_prefix("eval $(")
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(|inner| {
                inner.strip_prefix("apt-config shell ").or_else(|| inner.strip_prefix("\"$APT_CONFIG\" shell "))
            })
            .is_some_and(|asked| !asked.contains(['|', ';', '&', '`', '$', '(', ')', '<', '>']));
        if decodes_a_key || asks_apt {
            *line = "";
        }
    }
    keep.join("\n")
}

// ---------------------------------------------------------------- systemd

/// Parse a unit file into (section, key, value), reading lines as systemd's `config_parse` does:
///
/// * leading white space is skipped, and a line starting with `#` or `;` is a comment, also in the
///   middle of a continuation (it is left out and the continuation goes on);
/// * a line goes on in the next one only when it ends in an odd number of `\` as it stands: no
///   white space is trimmed first, so a line ending in `\ ` (a backslash and a space) is whole;
/// * the `\` that continues a line becomes a space, and the lines are joined;
/// * a continuation that reaches the end of the file is read as it is.
pub fn parse_unit(text: &str) -> Vec<(String, String, String)> {
    parse_lines(text.lines())
}

/// [`parse_unit`] for a file that systemd reads: lines end at `\n`, at a `\r` that is alone, at a
/// `\r\n` and at a NUL, as systemd ends them. `# note\rExecStart=/x` has a command in it.
pub fn parse_systemd_unit(text: &str) -> Vec<(String, String, String)> {
    parse_lines(systemd_lines(text).into_iter())
}

/// The lines of a file that systemd reads: at `\n`, `\r` and NUL, with `\r\n` one line end.
pub fn systemd_lines(text: &str) -> Vec<&str> {
    split_lines(text, true)
}

/// The lines of an `EnvironmentFile`: at `\n` and `\r` (systemd's env-file reader ends a line at a
/// lone `\r` too), with `\r\n` one line end.
pub fn environment_lines(text: &str) -> Vec<&str> {
    split_lines(text, false)
}

fn split_lines(text: &str, nul: bool) -> Vec<&str> {
    let mut lines = Vec::new();
    let (mut start, mut chars) = (0, text.char_indices().peekable());
    while let Some((at, c)) = chars.next() {
        if c == '\n' || c == '\r' || (nul && c == '\0') {
            lines.push(&text[start..at]);
            start = at + 1;
            if c == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
                chars.next();
                start += 1;
            }
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn parse_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    let mut continuing = false;
    let finish = |full: String, section: &mut String, out: &mut Vec<(String, String, String)>| {
        let t = full.trim();
        if t.starts_with('[') && t.ends_with(']') {
            *section = t[1..t.len() - 1].to_string();
        } else if let Some((k, v)) = full.split_once('=') {
            out.push((section.clone(), k.trim().to_string(), v.trim().to_string()));
        }
    };
    for raw in lines {
        let line = raw.trim_start_matches([' ', '\t', '\r', '\n']);
        if line.starts_with(['#', ';']) {
            continue;
        }
        if !continuing && line.trim_end().is_empty() {
            continue;
        }
        let slashes = line.bytes().rev().take_while(|b| *b == b'\\').count();
        if slashes % 2 == 1 {
            pending.push_str(&line[..line.len() - 1]);
            pending.push(' ');
            continuing = true;
            continue;
        }
        pending.push_str(line);
        continuing = false;
        finish(std::mem::take(&mut pending), &mut section, &mut out);
    }
    if continuing {
        finish(std::mem::take(&mut pending), &mut section, &mut out);
    }
    out
}

/// The text of a command as systemd runs it, which can differ from what the file says: quotes are
/// taken off, C escapes are decoded (`\xHH`, `\NNN` octal, `\uXXXX`, `\UXXXXXXXX`, `\s`, `\t`, `\n`,
/// `\\` ...), `%%` is `%`, `%T` is `/tmp` and `%V` is `/var/tmp`. `/t\x6dp/evil`, `/t"m"p/evil` and
/// `%T/evil` all run `/tmp/evil`. What cannot be read (a bad escape, a quote that is never closed)
/// is left as it stands. A command is judged as it stands and as this gives it.
pub fn systemd_sees(text: &str) -> String {
    let unescaped = unescape_command(text);
    let mut out = String::new();
    let mut chars = unescaped.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('%') => {
                chars.next();
                out.push('%');
            }
            Some('T') => {
                chars.next();
                out.push_str("/tmp");
            }
            Some('V') => {
                chars.next();
                out.push_str("/var/tmp");
            }
            _ => out.push('%'),
        }
    }
    out
}

/// [`systemd_sees`] for a unit with a name, which also has its other specifiers filled in
/// ([`fill_specifiers`]).
pub fn systemd_sees_in(text: &str, name: &str, hostname: &str, system: bool) -> String {
    let unescaped = unescape_command(text);
    // %T and %V first, with a %% kept as two characters until fill_specifiers turns it into one
    let mut early = String::new();
    let mut chars = unescaped.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    early.push_str("%%");
                    continue;
                }
                Some('T') => {
                    chars.next();
                    early.push_str("/tmp");
                    continue;
                }
                Some('V') => {
                    chars.next();
                    early.push_str("/var/tmp");
                    continue;
                }
                _ => {}
            }
        }
        early.push(c);
    }
    fill_specifiers(&early, name, hostname, system)
}

/// Take quotes off and decode C escapes, as systemd's `extract_first_word` does for a command line.
/// The text as it is when it cannot be read.
fn unescape_command(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut quote: Option<u8> = None;
    let mut i = 0;
    let hex = |digits: &[u8]| -> Option<u32> {
        (!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))
            .then(|| u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
            .flatten()
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let rest = &bytes[i + 1..];
            let simple = |c: u8| -> Option<u8> {
                Some(match c {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0b,
                    b'\\' => b'\\',
                    b'"' => b'"',
                    b'\'' => b'\'',
                    b's' => b' ',
                    _ => return None,
                })
            };
            if let Some(c) = rest.first().copied().and_then(simple) {
                out.push(c);
                i += 2;
                continue;
            }
            match rest.first().copied() {
                Some(b'x') if rest.len() >= 3 => {
                    if let Some(v) = hex(&rest[1..3]) {
                        out.push(v as u8);
                        i += 4;
                        continue;
                    }
                }
                Some(b'u') if rest.len() >= 5 => {
                    if let Some(c) = hex(&rest[1..5]).and_then(char::from_u32) {
                        out.extend_from_slice(c.to_string().as_bytes());
                        i += 6;
                        continue;
                    }
                }
                Some(b'U') if rest.len() >= 9 => {
                    if let Some(c) = hex(&rest[1..9]).and_then(char::from_u32) {
                        out.extend_from_slice(c.to_string().as_bytes());
                        i += 10;
                        continue;
                    }
                }
                Some(d @ b'0'..=b'7') => {
                    let digits: Vec<u8> =
                        rest.iter().take(3).take_while(|c| (b'0'..=b'7').contains(c)).copied().collect();
                    if digits.len() == 3 && d <= b'3' {
                        let value = digits.iter().fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0'));
                        out.push(value as u8);
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
            // not an escape that can be read: as it stands
            out.push(b);
            i += 1;
        } else if (b == b'"' || b == b'\'') && quote.is_none() {
            quote = Some(b);
            i += 1;
        } else if Some(b) == quote {
            quote = None;
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    if quote.is_some() {
        return text.to_string();
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host name, as systemd's `%H` has it.
pub fn hostname_of(ctx: &ScanCtx) -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|f| ctx.sys.read_string(f).ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// A command judged as it stands in the file and as systemd runs it.
pub fn analyze_as_systemd_runs(
    cmd: &str,
    own: bool,
    cfg: &Config,
    name: &str,
    hostname: &str,
    system: bool,
) -> Vec<CmdIssue> {
    let judge = |c: &str| if own { analyze_user_command(c, cfg) } else { analyze_command(c, cfg) };
    let mut issues = judge(cmd);
    let seen = systemd_sees_in(cmd, name, hostname, system);
    if seen != cmd {
        merge_issues(&mut issues, judge(&seen));
    }
    issues
}

pub const EXEC_KEYS: [&str; 8] = [
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPre",
    "ExecStopPost",
    "ExecReload",
    "ExecCondition",
];

fn is_unit_name(n: &str) -> bool {
    [".service", ".timer", ".socket", ".path"].iter().any(|e| n.ends_with(e))
}

/// The suffixes of every kind of unit that can be enabled or start something.
const UNIT_ENDINGS: [&str; 9] =
    [".service", ".timer", ".socket", ".path", ".mount", ".automount", ".target", ".swap", ".slice"];

/// Is it the name of a unit file?
pub(super) fn is_any_unit(name: &str) -> bool {
    UNIT_ENDINGS.iter().any(|e| name.ends_with(e))
}

/// Where the unit file a link leads to is, for what is said about the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In one of the places `check_systemd` goes through, or `/dev/null` (masked).
    Ok,
    /// The file is not there (a package was removed and its enable links were left), but its folder
    /// is one of the places: nothing to read, and nothing unusual.
    Gone,
    /// Anywhere else, or where it cannot be told.
    Odd,
}

/// Where the unit file that a link leads to is. The target is followed for real (links and `..`
/// all along the chain, as the kernel does), and its folder must be exactly one of `places` (also
/// followed): not "begins with", so that `/usr/lib/systemd/../../../tmp/x.service` is `/tmp`, and
/// `/usr/share/misc` or `~/.config/systemd-evil` are not systemd's. A target that is not there
/// is placed by its written path (`..` taken out, `/lib/` as `/usr/lib/`): in a unit folder it is a
/// link left behind, otherwise as unusual as ever. Any other reason it cannot be followed (no right
/// to look) is not approved.
fn unit_place(ctx: &ScanCtx, target: &str, places: &HashSet<PathBuf>) -> Place {
    if target == "/dev/null" {
        return Place::Ok;
    }
    match ctx.sys.canonicalize_real(&ctx.sys.path(target)) {
        Ok(real) => {
            let real = PathBuf::from(ctx.sys.display(&real));
            if real == Path::new("/dev/null") || real.parent().is_some_and(|folder| places.contains(folder)) {
                Place::Ok
            } else {
                Place::Odd
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let written = crate::pkgverify::tidy(target);
            // merged /usr: /lib is /usr/lib
            let written = match written.strip_prefix("/lib/") {
                Some(rest) => format!("/usr/lib/{rest}"),
                None => written,
            };
            if Path::new(&written).parent().is_some_and(|folder| places.contains(folder)) {
                Place::Gone
            } else {
                Place::Odd
            }
        }
        Err(_) => Place::Odd,
    }
}

/// The finding for an enable link that leads to a unit file that is not there.
fn dangling_finding(link: &str, written: &str, name: &str) -> Finding {
    Finding::new(
        Severity::Low,
        MODULE,
        "PERS-SYSTEMD-DANGLING",
        format!("Enabled unit link leads to a unit file that does not exist: {name}"),
    )
    .evidence(format!("{link} -> {written}"))
    .about([format!("{link} -> {written}")])
    .description("The unit is enabled by a link that was left behind when the package with the unit was removed (apt remove keeps them). It starts nothing, but it would start the unit if a file came back there.")
    .verify(Verify::cmd("ls -l").arg(link))
    .verify("systemctl list-unit-files --state=not-found")
}

/// The target of a link as it is for real, for reading what it leads to (the written target, with
/// `..` taken out, when it cannot be followed).
fn followed(ctx: &ScanCtx, target: &str) -> String {
    ctx.sys
        .canonicalize_real(&ctx.sys.path(target))
        .map(|real| ctx.sys.display(&real))
        .unwrap_or_else(|_| crate::pkgverify::tidy(target))
}

/// A `NAME=value` setting of a service's environment, without comment lines and the quotes around
/// the value.
fn setting(line: &str) -> Option<(&str, &str)> {
    let t = line.trim();
    if t.starts_with('#') || t.starts_with(';') {
        return None;
    }
    let (name, value) = t.split_once('=')?;
    Some((name.trim(), value.trim().trim_matches(|c| c == '"' || c == '\'')))
}

/// What a variable setting does that loads code into a service or a session: everything
/// [`secrets::judge_variable`] knows, as for `/etc/environment`, and more: `LD_PRELOAD`/`LD_AUDIT`
/// are Critical here, and library paths High wherever they point.
///
/// [`secrets::judge_variable`]: super::secrets::judge_variable
pub fn judge_environment_code(cfg: &Config, line: &str) -> Option<(Severity, String)> {
    let (name, value) = setting(line)?;
    let general = super::secrets::judge_variable(cfg, name, value)
        .map(|(severity, why)| (severity, format!("{name}: {}", super::secrets::hide_secrets(&why))));
    let here = match name {
        "LD_PRELOAD" | "LD_AUDIT" if !value.is_empty() => {
            Some((Severity::Critical, format!("{name}={value} loads that file into the service")))
        }
        "LD_LIBRARY_PATH" | "BASH_ENV" | "PYTHONPATH" | "PERL5LIB" if !value.is_empty() => {
            Some((Severity::High, format!("{name}={value} makes the service load code from there")))
        }
        _ => None,
    };
    match (general, here) {
        (Some(general), Some(here)) => Some(if here.0 >= general.0 { here } else { general }),
        (general, here) => here.or(general),
    }
}

/// A line of an `EnvironmentFile`: [`judge_environment_code`], and a variable that points at a
/// place where anyone can write.
pub fn judge_environment_line(cfg: &Config, line: &str) -> Option<(Severity, String)> {
    let (name, value) = setting(line)?;
    let writable = ["/tmp", "/var/tmp", "/dev/shm", "/home/", "/run/user/"];
    let place = value
        .split([':', ' '])
        .find(|part| writable.iter().any(|d| part.starts_with(d)))
        .map(|part| (Severity::High, format!("{name} points to {part}, where a user can write")));
    match (judge_environment_code(cfg, line), place) {
        (Some(code), Some(place)) => Some(if code.0 >= place.0 { code } else { place }),
        (code, place) => code.or(place),
    }
}

/// The files a path with `*`, `?` or `[...]` in it names, as systemd expands them (one level at a time).
fn expand_glob(ctx: &ScanCtx, col: &mut Collector, pattern: &str) -> Vec<String> {
    let mut found = vec![String::new()];
    for part in pattern.split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        for base in &found {
            if part.contains(['*', '?', '[']) {
                let dir = if base.is_empty() { "/" } else { base.as_str() };
                next.extend(
                    ctx.sys
                        .dir_names(dir)
                        .into_iter()
                        .filter(|name| ssh::glob_name_matches(part, name))
                        .map(|name| format!("{base}/{name}")),
                );
            } else {
                next.push(format!("{base}/{part}"));
            }
        }
        found = next;
        if found.len() > 1000 {
            col.gap(format!("EnvironmentFile={pattern} names more than 1000 files: only the first 1000 were read"));
            found.truncate(1000);
        }
    }
    found
}

/// A name as `systemd-escape -u` gives it back: `-` is `/`, and `\xNN` is the character with that
/// code.
fn unescape_unit(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'-' {
            out.push(b'/');
            at += 1;
        } else if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'x') {
            match name.get(at + 2..at + 4).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                Some(byte) => {
                    out.push(byte);
                    at += 4;
                }
                None => {
                    out.push(bytes[at]);
                    at += 1;
                }
            }
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fill in the specifiers of systemd (`%n`, `%N`, `%p`, `%P`, `%i`, `%I` (`%P` and `%I` are the unescaped forms), `%H`, `%h`, `%u`, `%U`,
/// `%t`, `%S`, `%C`, `%L`, `%E`, `%%`) in `text` for the unit `name` (the full name, with its
/// instance if it has one). The ones about the manager (`%h`, `%u`, `%U`, `%t`, `%S`, `%C`, `%L`,
/// `%E`) are given for a system unit only: a user's unit has other values. A specifier that is
/// not known or not given is left as it is, so that the caller sees that something is unfilled.
pub fn fill_specifiers(text: &str, name: &str, hostname: &str, system: bool) -> String {
    let (stem, _suffix) = name.rsplit_once('.').unwrap_or((name, ""));
    let (prefix, instance) = stem.split_once('@').unwrap_or((stem, ""));
    let (unescaped_prefix, unescaped_instance) = (unescape_unit(prefix), unescape_unit(instance));
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        let given: Option<&str> = match spec {
            '%' => Some("%"),
            'n' => Some(name),
            'N' => Some(stem),
            'p' => Some(prefix),
            'P' => Some(unescaped_prefix.as_str()),
            'i' => (!instance.is_empty()).then_some(instance),
            'I' => (!instance.is_empty()).then_some(unescaped_instance.as_str()),
            'H' => Some(hostname),
            'h' => system.then_some("/root"),
            'u' => system.then_some("root"),
            'U' => system.then_some("0"),
            't' => system.then_some("/run"),
            'S' => system.then_some("/var/lib"),
            'C' => system.then_some("/var/cache"),
            'L' => system.then_some("/var/log"),
            'E' => system.then_some("/etc"),
            _ => None,
        };
        match given {
            Some(value) => out.push_str(value),
            None => {
                out.push('%');
                out.push(spec);
            }
        }
    }
    out
}

/// What a unit sets in its environment, from `Environment=` and from the files `EnvironmentFile=`
/// names (wildcards expanded, `%i` and `%I` filled in with each instance enabled or running): a service that
/// loads `LD_PRELOAD` or code from where anyone can write. The same for a unit file and a drop-in,
/// where none of it shows in a command. What cannot be expanded is noted.
/// `systemctl cat NAME` for the unit whose file is `path`: a unit in a user folder (`/etc/systemd/user`,
/// `~/.config/systemd/user`, `/run/user/...`) belongs to the user manager, and `systemctl cat` without
/// `--user` shows another unit, or none.
pub fn unit_cat(path: &str, name: &str) -> Verify {
    if is_user_unit_path(path) {
        Verify::cmd("systemctl --user cat").arg(name)
    } else {
        Verify::cmd("systemctl cat").arg(name)
    }
}

/// `systemctl status NAME`, in the same scope as [`unit_cat`].
pub fn unit_status(path: &str, name: &str) -> Verify {
    if is_user_unit_path(path) {
        Verify::cmd("systemctl --user status").arg(name)
    } else {
        Verify::cmd("systemctl status").arg(name)
    }
}

/// Is a unit file at this path one of the user manager's?
pub fn is_user_unit_path(path: &str) -> bool {
    path.contains("/systemd/user/") || path.contains("/systemd/user.control/") || path.starts_with("/run/user/")
}

pub(crate) fn environment_findings(
    ctx: &ScanCtx,
    col: &mut Collector,
    unit: &str,
    source: &str,
    entries: &[(String, String, String)],
    enabled: &HashSet<String>,
    seen: &mut HashSet<String>,
) {
    for (_, _, value) in entries.iter().filter(|(_, k, _)| k == "Environment") {
        for word in super::common::split_quoted(value) {
            let Some((severity, what)) = judge_environment_code(ctx.cfg, &word) else { continue };
            if !seen.insert(format!("{source}\0{word}")) {
                continue;
            }
            col.push(
                Finding::new(
                    severity,
                    MODULE,
                    "PERS-SYSTEMD-ENVFILE",
                    format!("{unit} sets a variable that loads code: {word}"),
                )
                .evidence(format!("{source}: Environment={value}"))
                .about([format!("{source}: Environment={value}")])
                .description(format!("The unit sets {what}."))
                .verify(unit_cat(source, unit)),
            );
        }
    }
    for (_, _, value) in entries.iter().filter(|(_, k, _)| k == "EnvironmentFile") {
        let named = value.trim().trim_start_matches('-');
        if !named.starts_with('/') {
            continue;
        }
        let mut patterns = vec![named.to_string()];
        if named.contains('%') {
            let hostname = hostname_of(ctx);
            // the manager's own values hold for a system unit, not for one of a user's
            let system = !source.contains("/systemd/user/") && !source.contains("/.config/systemd/");
            // a template: %i, %I, %n, %N ... are filled in for each instance that is enabled
            let (stem, suffix) = unit.split_once("@.").map(|(s, x)| (s.to_string(), x.to_string())).unwrap_or_default();
            let names: Vec<String> = if stem.is_empty() {
                vec![unit.to_string()]
            } else {
                enabled
                    .iter()
                    .filter_map(|n| {
                        n.strip_prefix(&format!("{stem}@"))?.strip_suffix(&format!(".{suffix}"))?;
                        Some(n.clone())
                    })
                    .collect()
            };
            patterns = names
                .iter()
                .map(|name| fill_specifiers(named, name, &hostname, system))
                .filter(|p| !p.contains('%'))
                .collect();
            if patterns.is_empty() {
                col.gap_outside_baseline(format!("{source}: EnvironmentFile={named} could not be read: it names an instance or a specifier (%) that no enabled unit fills in"));
                continue;
            }
        }
        let mut files: Vec<String> = Vec::new();
        for pattern in &patterns {
            files.extend(expand_glob(ctx, col, pattern));
        }
        files.sort();
        files.dedup();
        for file in files {
            if !seen.insert(file.clone()) {
                continue;
            }
            let Ok(body) = ctx.sys.read_string(&file) else { continue };
            // a file in /run is written again at every start: its contents are judged, but it is not
            // compared with the baseline
            if !system::walked(ctx, &file).starts_with("/run/") {
                // the target can lie anywhere, so what says that it is a new kind of file to an
                // older baseline is why it is recorded, not where it is
                record_as(ctx, col, &file, "environment-file");
            }
            for (n, line) in environment_lines(&body).into_iter().enumerate() {
                let Some((severity, what)) = judge_environment_line(ctx.cfg, line) else { continue };
                col.push(
                    Finding::new(severity, MODULE, "PERS-SYSTEMD-ENVFILE", format!("{file}, read by {unit}, {}", if severity == Severity::Critical { "loads code into the service" } else { "sets a risky variable" }))
                        .path(&file)
.evidence(format!("{file}:{}: {}\n(read by {source} through EnvironmentFile)", n + 1, line.trim()))
                        .about([format!("{file}: {}", line.trim())])
                        .description(format!("The unit reads this file for its environment: {what}. Debian's own files in /etc/default hold settings, not code to load."))
                        .verify(Verify::cmd("cat").arg(&file))
                        .verify(unit_cat(source, unit)),
                );
            }
        }
    }
}

fn active_units(ctx: &ScanCtx, col: &mut Collector) -> Option<HashSet<String>> {
    if !ctx.sys.is_live() {
        return None;
    }
    let bin = crate::external_tools::find_binary("systemctl")?;
    let args = [
        "list-units",
        "--all",
        "--type=service,timer,socket,path",
        "--state=active",
        "--no-legend",
        "--plain",
        "--no-pager",
    ];
    match crate::external_tools::run_capture(&bin, &args, 30) {
        Ok(o) => Some(o.stdout.lines().filter_map(|l| l.split_whitespace().next()).map(|s| s.to_string()).collect()),
        Err(e) => {
            col.note(format!("systemctl could not run: {e}"));
            None
        }
    }
}

struct UnitRef {
    abs: String,
    name: String,
    scope: &'static str,
    local: bool,
}

fn check_systemd(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let active = active_units(ctx, col);
    // in systemd's own order of precedence: the "control" folders (systemctl set-property) first
    let mut dirs: Vec<(String, &'static str, bool)> = vec![
        ("/etc/systemd/system.control".into(), "system", true),
        ("/run/systemd/system.control".into(), "system", true),
        ("/etc/systemd/system".into(), "system", true),
        ("/run/systemd/system".into(), "system", true),
        ("/usr/local/lib/systemd/system".into(), "system", true),
        ("/usr/lib/systemd/system".into(), "system", false),
        ("/lib/systemd/system".into(), "system", false),
        ("/etc/systemd/user".into(), "user", true),
        ("/etc/xdg/systemd/user".into(), "user", true),
        ("/run/systemd/user".into(), "user", true),
        ("/usr/local/lib/systemd/user".into(), "user", true),
        ("/usr/local/share/systemd/user".into(), "user", true),
        ("/usr/share/systemd/user".into(), "user", false),
        ("/usr/lib/systemd/user".into(), "user", false),
    ];
    for (_, uid, home) in homes {
        dirs.push((format!("{home}/.config/systemd/user.control"), "user", true));
        dirs.push((format!("{home}/.config/systemd/user"), "user", true));
        dirs.push((format!("{home}/.local/share/systemd/user"), "user", true));
        // "systemctl --user --runtime": gone at logout, and the user can write there
        dirs.push((format!("/run/user/{uid}/systemd/user.control"), "user", true));
        dirs.push((format!("/run/user/{uid}/systemd/user"), "user", true));
    }

    // the folders a unit link may lead into, as they are for real
    let places: HashSet<PathBuf> = dirs
        .iter()
        .filter_map(|(dir, _, _)| ctx.sys.canonicalize_real(&ctx.sys.path(dir)).ok())
        .map(|real| PathBuf::from(ctx.sys.display(&real)))
        .collect();

    // step 1: find unit files and enabled units (links in *.wants/*.requires)
    let mut enabled: HashSet<String> = HashSet::new();
    let mut seen_real = HashSet::new();
    let mut units: Vec<UnitRef> = Vec::new();
    let mut switched_on = std::collections::BTreeMap::new();
    for (dir, scope, local) in &dirs {
        let real = ctx.sys.path(dir);
        let canon = ctx.sys.canonicalize_real(&real).unwrap_or_else(|_| real.clone());
        if !seen_real.insert(canon) || !ctx.sys.may_read(dir) {
            continue;
        }
        for e in ctx.sys.walk(&real).max_depth(2).filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_any_unit(&name) {
                continue;
            }
            let abs = ctx.sys.display(e.path());
            let parent = e
                .path()
                .parent()
                .and_then(|p| p.file_name())
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            let in_wants = e.depth() == 2
                && (parent.ends_with(".wants") || parent.ends_with(".requires") || parent.ends_with(".upholds"));
            // what is enabled, for the baseline; /run is empty again after a restart
            if in_wants && !abs.starts_with("/run/") {
                let target = match ctx.sys.read_link(&abs) {
                    Some(t) => crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&abs, &t)),
                    None => format!(
                        "a file, sha256 {}",
                        ctx.sys
                            .open_entry(&e)
                            .ok()
                            .and_then(|f| ctx.sys.sha256_once(f, 1024 * 1024).map(|h| h.0))
                            .unwrap_or_else(|| "(content not checked)".into())
                    ),
                };
                switched_on.insert(abs.clone(), target);
            }
            if in_wants {
                if is_unit_name(&name) {
                    enabled.insert(name.clone());
                }
                // every kind of unit (a .mount or .target can start things too), not only four
                if e.path_is_symlink() {
                    if let Some(t) = ctx.sys.read_link(&abs) {
                        let target = ctx.sys.resolve_link_target(&abs, &t);
                        let place = unit_place(ctx, &target, &places);
                        if place == Place::Gone {
                            col.push(dangling_finding(&abs, &t, &name));
                        }
                        if place == Place::Odd {
                            col.push(
                                Finding::new(Severity::High, MODULE, "PERS-SYSTEMD-LINK", format!("Enabled unit points to an unusual location: {name}"))
                                    .path(&abs)
.evidence(format!("{abs} -> {t}"))
                                    .about([format!("{abs} -> {t}")])
                                    .description("The unit is enabled through a symlink pointing outside systemd's normal directories. That way a unit file can be hidden in e.g. /tmp or /opt.")
                                    .verify(Verify::cmd("ls -l").arg(&abs))
                                    .verify(unit_cat(&abs, &name)),
                            );
                            // what it leads to is read in any case
                            units.push(UnitRef { abs: followed(ctx, &target), name: name.clone(), scope, local: true });
                        }
                    }
                }
                continue;
            }
            if !is_unit_name(&name) {
                continue;
            }
            if e.depth() == 1 {
                units.push(UnitRef { abs, name, scope, local: *local });
            }
        }
    }

    // step 2: read and assess every unit file
    let mut summaries = Vec::new();
    let mut env_files_seen: HashSet<String> = HashSet::new();
    // a template is filled in with each instance there is: enabled, or running now (started by a
    // socket or another unit without being enabled)
    let instances: HashSet<String> = enabled.iter().chain(active.iter().flatten()).cloned().collect();
    for u in units {
        let is_link = ctx.sys.symlink_metadata(&u.abs).map(|m| m.file_type().is_symlink()).unwrap_or(false);
        let mut read_from = u.abs.clone();
        // a unit file that is a link to a file outside systemd's own folders (`systemctl link
        // /opt/app/x.service`) is a local unit like any other, and the file it leads to is the unit
        let mut linked_out: Option<String> = None;
        if is_link {
            if let Some(t) = ctx.sys.read_link(&u.abs) {
                let target = ctx.sys.resolve_link_target(&u.abs, &t);
                if target == "/dev/null" {
                    continue; // masked unit
                }
                let place = unit_place(ctx, &target, &places);
                if u.local && place == Place::Gone {
                    col.push(dangling_finding(&u.abs, &t, &u.name));
                }
                if u.local && place == Place::Odd {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-SYSTEMD-LINK", format!("Unit file is a link to an unusual location: {}", u.name))
                            .evidence(format!("{} -> {t}", u.abs))
                            .about([format!("{} -> {t}", u.abs)])
                            .description("The unit file is a symlink to a file outside systemd's normal directories, so the unit can live anywhere, in /tmp or /opt, say.")
                            .verify(Verify::cmd("ls -l").arg(&u.abs))
                            .verify(unit_cat(&u.abs, &u.name)),
                    );
                    linked_out = Some(target.clone());
                }
                read_from = target;
            }
        }
        let Ok(text) = ctx.sys.read_string(&read_from) else { continue };
        let entries = parse_systemd_unit(&text);
        environment_findings(ctx, col, &u.name, &u.abs, &entries, &instances, &mut env_files_seen);
        let exec: Vec<String> = entries
            .iter()
            .filter(|(_, k, _)| EXEC_KEYS.contains(&k.as_str()))
            .map(|(_, k, v)| format!("{k}={v}"))
            .collect();
        let envs: Vec<String> = entries
            .iter()
            .filter(|(_, k, _)| k == "Environment" || k == "EnvironmentFile")
            .map(|(_, k, v)| format!("{k}={v}"))
            .collect();
        let timer_info: Vec<String> =
            entries.iter().filter(|(s, _, _)| s == "Timer").map(|(_, k, v)| format!("{k}={v}")).collect();
        let is_enabled = enabled.contains(&u.name);
        let is_active = active.as_ref().map(|a| a.contains(&u.name));
        let real_local = u.local && (!is_link || linked_out.is_some());
        // folders emptied at every logout or boot are not recorded in the baseline
        let passing =
            ["/run/user/", "/run/systemd/user/", "/run/systemd/system.control/"].iter().any(|d| u.abs.starts_with(d));
        // a unit linked until logout ("systemctl --user --runtime link") counts like a file
        let runtime_link = is_link && u.abs.starts_with("/run/user/");

        if real_local {
            if !passing {
                record(ctx, col, &u.abs);
            }
            check_perms(ctx, col, &u.abs, "PERS-SYSTEMD-PERMS", "systemd unit");
        }

        let mut issues = Vec::new();
        // a user's own services naturally point into the home folder
        let own = u.scope == "user" && ["/home/", "/root/", "/run/user/"].iter().any(|d| u.abs.starts_with(d));
        let host = hostname_of(ctx);
        for line in exec.iter().chain(envs.iter()) {
            let cmd =
                line.split_once('=').map(|(_, v)| v.trim_start_matches(['-', '@', ':', '+', '!', '|'])).unwrap_or(line);
            // as the file says it, and as systemd runs it (escapes, quotes, %T)
            merge_issues(&mut issues, analyze_as_systemd_runs(cmd, own, ctx.cfg, &u.name, &host, u.scope == "system"));
        }
        if !u.local {
            // units from packages (/usr/lib/systemd): debsums catches changes; report clear backdoors only
            issues.retain(|i| i.severity == Severity::Critical);
        }
        let state = format!(
            "{}{}",
            if is_enabled { "enabled" } else { "not enabled" },
            match is_active {
                Some(true) => ", active",
                Some(false) => ", inactive",
                None => "",
            }
        );
        // what a path or socket unit waits for
        let triggers = if u.name.ends_with(".path") || u.name.ends_with(".socket") {
            hooks::trigger_lines(&text)
        } else {
            Vec::new()
        };
        let body: Vec<String> =
            exec.iter().chain(envs.iter()).chain(timer_info.iter()).chain(triggers.iter()).cloned().collect();
        let evidence = format!(
            "{}{} ({}, {state})\n{}",
            u.abs,
            if read_from != u.abs { format!(" -> {read_from}") } else { String::new() },
            u.scope,
            clip(&body.join("\n"), 800)
        );
        // the unit, and each thing it runs or waits for
        let from = if read_from != u.abs { format!("{} -> {read_from}", u.abs) } else { u.abs.clone() };
        let about: Vec<String> =
            std::iter::once(from).chain(body.iter().map(|line| format!("{}: {line}", u.abs))).collect();
        let kind = match u.name.rsplit('.').next() {
            Some("timer") => "timer",
            Some("path") => "path trigger",
            Some("socket") => "socket",
            _ => "unit",
        };

        if let Some(mut f) = issue_finding(
            "PERS-SYSTEMD-EXEC",
            format!("Suspicious command in systemd {kind}: {}", u.name),
            &issues,
            evidence.clone(),
            "The unit starts something that looks like a backdoor or a downloaded script.",
        ) {
            if is_enabled && f.severity == Severity::High {
                f.severity = Severity::Critical;
            }
            col.push(
                f.about(&about)
                    .verify(unit_cat(&u.abs, &u.name))
                    .verify(unit_status(&u.abs, &u.name))
                    .verify(Verify::cmd("dpkg -S").arg(&read_from)),
            );
        } else if real_local && u.scope == "system" && !ctx.cfg.allowed_systemd_units.contains(&u.name) {
            // timers and path triggers run things later; a socket lets the network start them
            let sev = if is_enabled
                && (kind == "timer"
                    || kind == "path trigger"
                    || kind == "socket" && hooks::listens_to_network(&triggers))
            {
                Severity::Medium
            } else {
                Severity::Low
            };
            col.push(
                Finding::new(sev, MODULE, "PERS-SYSTEMD-LOCAL", format!("Locally created systemd {kind}: {}", u.name))
                    .evidence(evidence.clone())
                    .about(&about)
                    .description("The unit file is in /etc/systemd/system (or /usr/local) and does not come from a package. Check that it is intended and otherwise add it to allowed_systemd_units.")
                    .verify(unit_cat(&u.abs, &u.name))
                    .verify(Verify::cmd("dpkg -S").arg(&u.abs))
                    .verify("systemctl list-timers --all"),
            );
        } else if (real_local || runtime_link)
            && u.scope == "user"
            && !u.abs.starts_with("/etc/")
            && !ctx.cfg.allowed_systemd_units.contains(&u.name)
        {
            let place = if u.abs.starts_with("/run/user/") {
                "systemd user unit that lasts until logout"
            } else if own {
                "systemd user unit in a home directory"
            } else {
                "Locally added systemd user unit"
            };
            col.push(
                Finding::new(if is_enabled { Severity::Medium } else { Severity::Low }, MODULE, "PERS-SYSTEMD-USER", format!("{place}: {}", u.name))
                    .evidence(evidence.clone())
                    .about(&about)
                    .description("User units start when the user logs in (or at boot with lingering) and need no root privileges – a common way to survive reboots.")
                    .verify(Verify::cmd("cat").arg(&u.abs))
                    .verify("loginctl list-users; ls /var/lib/systemd/linger"),
            );
        }

        if u.local {
            summaries.push(UnitSummary {
                name: u.name,
                path: u.abs,
                scope: u.scope.to_string(),
                enabled: is_enabled,
                active: is_active,
                local: real_local,
                exec,
            });
        }
    }
    summaries.sort_by(|a, b| a.name.cmp(&b.name));
    col.inventory.units = summaries;
    col.inventory.enabled_units = Some(switched_on);
}

// ---------------------------------------------------------------- cron

/// Split a cron line into (schedule, user, command). `None` for comments and variables.
pub fn parse_cron_line(line: &str, has_user: bool) -> Option<(String, Option<String>, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let first = t.split_whitespace().next()?;
    if first.contains('=') && !first.starts_with('@') {
        return None; // MAILTO=root, SHELL=/bin/sh
    }
    let n_sched = if first.starts_with('@') { 1 } else { 5 };
    let n = n_sched + usize::from(has_user);
    let mut rest = t;
    let mut fields = Vec::new();
    for _ in 0..n {
        rest = rest.trim_start();
        let end = rest.find(char::is_whitespace)?;
        fields.push(&rest[..end]);
        rest = &rest[end..];
    }
    let cmd = rest.trim().to_string();
    if cmd.is_empty() {
        return None;
    }
    let sched = fields[..n_sched].join(" ");
    let user = has_user.then(|| fields[n_sched].to_string());
    Some((sched, user, cmd))
}

/// `/etc/anacrontab`: `period delay job-id command` lines run as root by anacron, with the same
/// variables as a crontab.
fn check_anacrontab(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/anacrontab";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    check_perms(ctx, col, path, "PERS-CRON-PERMS", "Anacron file");
    for line in text.lines() {
        cron_variable_finding(ctx.cfg, col, path, line, false);
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || cron_variable(t).is_some() {
            continue;
        }
        let words: Vec<&str> = t.splitn(4, char::is_whitespace).collect();
        let Some(command) = words.get(3).map(|c| c.trim()).filter(|c| !c.is_empty()) else { continue };
        let issues = analyze_command(command, ctx.cfg);
        if let Some(f) = issue_finding(
            "PERS-CRON-CMD",
            format!("Suspicious job in {path}"),
            &issues,
            format!("{path}: {t}"),
            "anacron runs the job as root, at boot or when a period has passed.",
        ) {
            col.push(f.about([format!("{path}: {t}")]).verify(Verify::cmd("cat").arg(path)));
        } else if !is_debians_anacron_job(command) {
            // Debian's file has four jobs, each running its own folder; any other runs as root
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-CRON-UNKNOWN", format!("Unknown job in {path}"))
                    .path(path)
.evidence(format!("{path}: {t}"))
                    .about([format!("{path}: {t}")])
                    .description("anacron runs the job as root. Debian's file only runs run-parts over /etc/cron.daily, /etc/cron.weekly, /etc/cron.monthly and /etc/cron.yearly.")
                    .verify(Verify::cmd("cat").arg(path)),
            );
        }
    }
}

/// `run-parts --report /etc/cron.daily` (or weekly, monthly, yearly): what Debian's own anacrontab runs.
fn is_debians_anacron_job(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    matches!(words.as_slice(), ["run-parts", "--report", dir] if ["/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.yearly"].contains(dir))
}

/// An `at` job's file split into the lines `at` writes to set up the environment, and the commands.
/// The whole file is run by `/bin/sh`, so every line that is not exactly one of at's own is a command:
/// the job's own text between the line `${SHELL:-/bin/sh} << 'marcinDELIMITER…'` and the delimiter,
/// that line itself, and anything before or after. The delimiter is the exact one named on that line
/// (`at` adds a random ending), and only a line equal to it ends the text, as the shell reads it: a
/// line that merely begins the same way, which anyone can write in their own job, ends nothing.
fn at_parts(text: &str) -> (Vec<&str>, Vec<&str>) {
    let mut environment = Vec::new();
    let mut commands = Vec::new();
    let mut lines = text.split('\n');
    let mut delimiter = None;
    for line in lines.by_ref() {
        if line.starts_with("${SHELL:-/bin/sh} <<") {
            delimiter = line.split("<<").nth(1).map(|d| d.trim().trim_matches(|c| c == '\'' || c == '"'));
            commands.push(line);
            break;
        }
        if is_ats_own_line(line) {
            environment.push(line);
        } else {
            commands.push(line);
        }
    }
    // the job's text, then whatever follows the delimiter: both are run
    commands.extend(lines.filter(|line| Some(*line) != delimiter));
    (environment, commands)
}

/// Is the line one `at` itself writes before the job: a comment, `umask`, `NAME=value; export NAME`,
/// or the lines that change to the job's folder? A value or a folder holds no unescaped shell
/// character (`at` escapes them), so a command cannot hide in one.
fn is_ats_own_line(line: &str) -> bool {
    let t = line.trim();
    let plain = |text: &str| {
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                chars.next();
            } else if c.is_whitespace() || ";|&<>`$()'\"".contains(c) {
                return false;
            }
        }
        true
    };
    t.is_empty()
        || t.starts_with('#')
        || t == "}"
        || t == "exit 1"
        || t == "echo 'Execution directory inaccessible' >&2"
        || t.strip_prefix("umask ").is_some_and(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
        || t.strip_prefix("cd ").and_then(|rest| rest.strip_suffix(" || {")).is_some_and(plain)
        || t.rsplit_once("; export ").is_some_and(|(assignment, name)| {
            assignment.split_once('=').is_some_and(|(set, value)| {
                set == name
                    && !set.is_empty()
                    && set.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && plain(value)
            })
        })
}

/// `NAME=value` in a crontab (cron allows spaces around the `=`), when the line is one.
pub fn cron_variable(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.starts_with('#') || t.starts_with('@') {
        return None;
    }
    let (name, value) = t.split_once('=')?;
    let name = name.trim();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| (name.to_string(), value.trim().trim_matches(|c| c == '"' || c == '\'').to_string()))
}

/// What a crontab variable does to every job after it, when it is one that can run something: the
/// shell the jobs go through, the folders their commands are looked for in, and the files a shell or
/// the loader runs first. Debian's own values (`SHELL=/bin/sh`, `PATH=/usr/local/sbin:...`) are fine.
pub fn judge_cron_variable(name: &str, value: &str) -> Option<(Severity, String)> {
    let standard_shells = ["/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"];
    match name {
        "SHELL" if !standard_shells.contains(&value) => {
            Some((Severity::High, format!("every job of the file runs through {value}, not an ordinary shell")))
        }
        "PATH" => {
            let bad: Vec<&str> = value
                .split(':')
                .filter(|dir| {
                    !dir.starts_with('/')
                        || ["/tmp", "/var/tmp", "/dev/shm", "/home", "/run/user", "/var/lib", "/opt"]
                            .iter()
                            .any(|d| *dir == *d || dir.starts_with(&format!("{d}/")))
                })
                .collect();
            (!bad.is_empty()).then(|| {
                (
                    Severity::High,
                    format!(
                        "jobs look for their commands in {}, where a program can be put in place of a system one",
                        bad.iter()
                            .map(|d| if d.is_empty() { "(an empty entry)" } else { *d })
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })
        }
        "BASH_ENV" | "ENV" if !value.is_empty() => {
            Some((Severity::High, format!("a shell started by a job runs {value} first")))
        }
        n if n.starts_with("LD_") && !value.is_empty() => {
            Some((Severity::Critical, format!("{n}={value} loads code into every job")))
        }
        _ => None,
    }
}

/// A finding for a crontab variable that can run something.
fn cron_variable_finding(cfg: &Config, col: &mut Collector, path: &str, line: &str, own: bool) {
    let Some((name, value)) = cron_variable(line) else { return };
    // cron's own rules (the shell, PATH ...), then what any environment is judged by
    let Some((severity, what)) =
        judge_cron_variable(&name, &value).or_else(|| super::secrets::judge_variable(cfg, &name, &value))
    else {
        return;
    };
    // a person's own crontab or job runs as that person: another shell or folder in PATH is
    // ordinary there, and only code loaded into every job is worth more than a look
    let severity = match (own, name.as_str()) {
        (true, "SHELL" | "PATH") => Severity::Low,
        (true, _) => severity.min(Severity::Medium),
        _ => severity,
    };
    col.push(
        Finding::new(severity, MODULE, "PERS-CRON-ENV", format!("{name} is set in {path}"))
            .path(path)
.evidence(format!("{path}: {}", line.trim()))
            .about([format!("{path}: {}", line.trim())])
            .description(format!("Cron sets {name} for the jobs of the file: {what}. Jobs run as the user of the file, root for the system files."))
            .verify(Verify::cmd("cat").arg(path)),
    );
}

fn check_cron(ctx: &ScanCtx, col: &mut Collector) {
    // (path, has a user field, system file)
    let mut files: Vec<(String, bool, bool)> = vec![("/etc/crontab".into(), true, true)];
    for n in listed(ctx, col, "/etc/cron.d") {
        files.push((format!("/etc/cron.d/{n}"), true, true));
    }
    let spool = ctx.sys.dir_names("/var/spool/cron/crontabs");
    if spool.is_empty() && ctx.sys.exists("/var/spool/cron/crontabs") && !ctx.privileged {
        col.gap("/var/spool/cron/crontabs could not be read (needs root)");
    }
    for n in spool {
        files.push((format!("/var/spool/cron/crontabs/{n}"), false, false));
    }

    for (path, has_user, system) in files {
        let text = match ctx.sys.read_string(&path) {
            Ok(t) => t,
            Err(e) => {
                if !e.is_not_found() {
                    col.note(e.to_string());
                }
                continue;
            }
        };
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-CRON-PERMS", "Cron file");
        let fname = path.rsplit('/').next().unwrap_or("").to_string();
        let allowed = ctx
            .cfg
            .allowed_cron_files
            .iter()
            .any(|a| (system && *a == fname) || (!system && *a == format!("crontabs/{fname}")));
        let mut entries = Vec::new();
        for line in text.lines() {
            cron_variable_finding(ctx.cfg, col, &path, line, !system);
            let Some((sched, user, cmd)) = parse_cron_line(line, has_user) else { continue };
            entries.push(line.trim().to_string());
            let issues = if system { analyze_command(&cmd, ctx.cfg) } else { analyze_user_command(&cmd, ctx.cfg) };
            let who = user.clone().unwrap_or_else(|| fname.clone());
            if let Some(f) = issue_finding(
                "PERS-CRON-CMD",
                format!("Suspicious cron job in {path}"),
                &issues,
                format!("{path}: {}\n(runs as {who}, schedule {sched})", line.trim()),
                "The cron job looks like it starts a backdoor or a downloaded script.",
            ) {
                col.push(
                    f.about([format!("{path}: {}", line.trim())])
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("crontab -l -u").arg(&who)),
                );
            } else if sched == "@reboot" && !allowed {
                col.push(
                    Finding::new(
                        Severity::Medium,
                        MODULE,
                        "PERS-CRON-REBOOT",
                        format!("Cron job that runs at every boot ({path})"),
                    )
                    .path(&path)
                    .evidence(format!("{path}: {}", line.trim()))
                    .about([format!("{path}: {}", line.trim())])
                    .description(
                        "@reboot jobs start automatically at every reboot and are an easy way to keep a foothold.",
                    )
                    .verify(Verify::cmd("cat").arg(&path)),
                );
            }
        }
        let about: Vec<String> = entries.iter().map(|e| format!("{path}: {e}")).collect();
        if !system && !entries.is_empty() && !allowed {
            col.push(
                // root's jobs change what runs as root; a user's own jobs are worth a look. What a
                // job runs is judged separately (and a program of no package raises this)
                Finding::new(if fname == "root" { Severity::Medium } else { Severity::Low }, MODULE, "PERS-CRON-USER", format!("User crontab for {fname}"))
                    .path(&path)
.evidence(format!("{path}\n{}", clip(&entries.join("\n"), 800)))
                    .about(&about)
                    .description("The user has their own scheduled jobs. Check that they are known and otherwise add \"crontabs/<user>\" to allowed_cron_files.")
                    .verify(Verify::cmd("crontab -l -u").arg(&fname)),
            );
        } else if system && path != "/etc/crontab" && !allowed {
            col.push(
                Finding::new(
                    Severity::Low,
                    MODULE,
                    "PERS-CRON-UNKNOWN",
                    format!("Unknown file in /etc/cron.d: {fname}"),
                )
                .path(&path)
                .evidence(format!("{path}\n{}", clip(&entries.join("\n"), 800)))
                .about([&path])
                .about(&about)
                .description("The file is not among the known Debian default files. Check which package it belongs to.")
                .verify(Verify::cmd("dpkg -S").arg(&path))
                .verify(Verify::cmd("cat").arg(&path)),
            );
        }
    }

    // a script is known by its name only when a package owns the file as it is: a script that no
    // package installed, or one a package installed and someone changed, only has its name
    let mut periodic: Vec<String> = Vec::new();
    for period in ["hourly", "daily", "weekly", "monthly", "yearly"] {
        let dir = format!("/etc/cron.{period}");
        periodic.extend(listed(ctx, col, &dir).into_iter().map(|name| format!("{dir}/{name}")));
    }
    let owned = ctx.sys.exists("/var/lib/dpkg/status").then(|| crate::pkgverify::owned_paths(ctx.sys, &periodic));
    check_anacrontab(ctx, col);

    for period in ["hourly", "daily", "weekly", "monthly", "yearly"] {
        let dir = format!("/etc/cron.{period}");
        for name in listed(ctx, col, &dir) {
            let path = format!("{dir}/{name}");
            record(ctx, col, &path);
            check_perms(ctx, col, &path, "PERS-CRON-PERMS", "Cron script");
            let text = ctx.sys.read_string(&path).unwrap_or_default();
            let mut issues: Vec<CmdIssue> = Vec::new();
            let mut lines = Vec::new();
            let judged = without_key_installation(&text);
            for line in judged.lines().filter(|l| !l.trim_start().starts_with('#')) {
                let found = analyze_command(line, ctx.cfg);
                if !found.is_empty() {
                    lines.push(line.trim().to_string());
                }
                merge_issues(&mut issues, found);
            }
            // Debian's own scripts sometimes download with curl or wget: require at least High for known files
            let known =
                ctx.cfg.allowed_cron_files.contains(&name) && owned.as_ref().is_none_or(|owned| owned.contains(&path));
            if known {
                issues.retain(|i| i.severity >= Severity::High);
            }
            if let Some(f) = issue_finding(
                "PERS-CRON-CMD",
                format!("Suspicious content in cron script: {path}"),
                &issues,
                format!("{path}\n{}", clip(&lines.join("\n"), 800)),
                "The script runs automatically from cron/anacron.",
            ) {
                col.push(
                    f.about(lines.iter().map(|l| format!("{path}: {l}")))
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("dpkg -S").arg(&path)),
                );
            } else if !known {
                col.push(
                    Finding::new(Severity::Low, MODULE, "PERS-CRON-UNKNOWN", format!("Unknown cron script: {path}"))
                        .evidence(path.clone())
                        .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                        .description("The script runs regularly but is not among the known Debian default scripts.")
                        .verify(Verify::cmd("dpkg -S").arg(&path))
                        .verify(Verify::cmd("cat").arg(&path)),
                );
            }
        }
    }

    let jobs: Vec<String> =
        listed(ctx, col, "/var/spool/cron/atjobs").into_iter().filter(|n| !n.starts_with('.')).collect();
    // what each job runs: after the environment `at` saves, the commands the person typed
    for job in &jobs {
        let path = format!("/var/spool/cron/atjobs/{job}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut lines = Vec::new();
        // `at` writes the environment it saved, then the job's commands: at's own lines are judged
        // only as the variables they set, every other line of the file as a command
        let (environment, commands) = at_parts(&text);
        for line in environment {
            cron_variable_finding(ctx.cfg, col, &path, line.split(';').next().unwrap_or(""), true);
        }
        for line in commands.iter().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let found = analyze_command(line, ctx.cfg);
            if !found.is_empty() {
                lines.push(line.to_string());
            }
            merge_issues(&mut issues, found);
        }
        if let Some(f) = issue_finding(
            "PERS-CRON-CMD",
            format!("Suspicious at job: {job}"),
            &issues,
            format!("{path}\n{}", clip(&lines.join("\n"), 800)),
            "An at job runs once, as the user who made it, at the time it names.",
        ) {
            col.push(
                f.about(lines.iter().map(|l| format!("{path}: {l}")))
                    .verify(Verify::cmd("at -c").arg(job))
                    .verify(Verify::cmd("cat").arg(&path)),
            );
        }
    }
    let at_jobs = jobs.len();
    if at_jobs > 0 {
        col.push(
            Finding::new(Severity::Medium, MODULE, "PERS-AT-JOBS", format!("{at_jobs} pending at job(s)"))
                .evidence("/var/spool/cron/atjobs")
                .about(jobs.iter().map(|job| format!("/var/spool/cron/atjobs/{job}")))
                .description("at jobs run once at a given time and can be used to restart a backdoor.")
                .verify("atq")
                .verify("at -c <jobbnummer>"),
        );
    }
}

// ---------------------------------------------------------------- rc.local / ld.so.preload

fn check_rc_local(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/rc.local";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    let active: Vec<&str> =
        text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "exit 0").collect();
    if active.is_empty() {
        return;
    }
    let mut issues: Vec<CmdIssue> = Vec::new();
    for l in &active {
        merge_issues(&mut issues, analyze_command(l, ctx.cfg));
    }
    let executable = ctx.sys.metadata(path).map(|m| crate::perms::executable(m.mode())).unwrap_or(false);
    let sev = max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium);
    col.push(
        Finding::new(sev, MODULE, "PERS-RC-LOCAL", "/etc/rc.local contains commands")
            .evidence(format!(
                "{path} ({})\n{}",
                if executable { "executable – started by systemd at boot" } else { "not executable" },
                clip(&active.join("\n"), 800)
            ))
            .about(&active)
            .description(if issues.is_empty() {
                "rc.local is rarely used in Debian 13. Commands here run as root at every boot if the file is executable.".to_string()
            } else {
                format!("rc.local runs as root at boot. Suspicious: {}.", reasons(&issues))
            })
            .verify(Verify::cmd("cat").arg(path))
            .verify("systemctl status rc-local.service"),
    );
}

/// The names in a folder that decides what is checked (cron, PAM, sudoers, udev, modprobe ...). A
/// folder that cannot be listed is said so, in a note: it is not an empty folder, and the checks
/// would otherwise find nothing in it and say nothing.
pub(crate) fn listed(ctx: &ScanCtx, col: &mut Collector, dir: &str) -> Vec<String> {
    match ctx.sys.dir_names_checked(dir) {
        Ok(names) => names,
        // not there (or a part of its path is no folder): nothing to list
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(20) => Vec::new(),
        Err(e) => {
            col.gap(format!(
                "{dir} could not be read as a list of files ({e}{}): it was not taken for an empty folder",
                if e.kind() == std::io::ErrorKind::PermissionDenied { ", needs root" } else { "" }
            ));
            Vec::new()
        }
    }
}

/// The most files that `include` lines may bring in, in a configuration that follows them (PAM,
/// sudoers, apt, ld.so.conf). The files of the folder itself are not counted: a hundred of them
/// must not use up what the files they include would get.
pub(crate) const MOST_INCLUDED_FILES: usize = 300;

/// Queue a file that an `include` names, unless that is more than [`MOST_INCLUDED_FILES`]: then say
/// so, once, with a finding, since what lies in the files left out was not read.
pub(crate) fn add_included(
    col: &mut Collector,
    files: &mut Vec<String>,
    listed: usize,
    kind: &str,
    cut: &mut bool,
    file: String,
) {
    if files.len() - listed < MOST_INCLUDED_FILES {
        files.push(file);
    } else if !std::mem::replace(cut, true) {
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-INCLUDE-LIMIT", format!("{kind} files include more than the scanner reads"))
                .evidence(format!("More than {MOST_INCLUDED_FILES} files are brought in by include lines; the rest were not read"))
                .about([format!("{kind} include limit")])
                .description("These configuration files can pull in others with include lines. Here they pull in more than any ordinary setup does, and the scanner stopped there, so settings the system uses were not checked. That is a way to hide one setting among many files.")
                .verify(Verify::cmd("grep -rn include").arg(match kind {
                    "PAM" => "/etc/pam.d",
                    "sudoers" => "/etc/sudoers.d",
                    "apt" => "/etc/apt",
                    _ => "/etc/ld.so.conf.d",
                })),
        );
    }
}

/// The folders the loader searches without being told to.
const LIBRARY_DEFAULTS: [&str; 6] =
    ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"];

/// Why a folder of libraries (or programs) is a danger: a temporary or home folder, or one that an
/// ordinary user can change: the folder itself, or any folder above it, since whoever can write
/// there can move the one below aside and put their own in its place. A folder that is not there
/// yet is judged by the nearest one that is: whoever can write there can make it. The loader's cache
/// is used by setuid programs too, so a library from such a folder is a way to become root.
pub(super) fn unsafe_library_folder(ctx: &ScanCtx, dir: &str) -> Option<String> {
    if ctx.cfg.is_temp_path(dir) || ["/home/", "/root/", "/var/www/"].iter().any(|p| dir.starts_with(p)) {
        return Some("a temporary, home or web folder".into());
    }
    let walked = system::walked(ctx, dir);
    let mut at = std::path::Path::new(&walked);
    let mut missing = false;
    // the folder below the one looked at, when it is there and belongs to root
    let mut below_is_roots = false;
    loop {
        let name = at.to_string_lossy().into_owned();
        match ctx.sys.metadata(&name) {
            Ok(m) => {
                // in a sticky folder (like /tmp) others cannot move what is not theirs
                let held = below_is_roots && crate::perms::sticky(m.mode());
                // Debian's `staff` may write below /usr/local
                let staff = m.gid() == 50
                    && (name == "/usr/local"
                        || crate::exceptions::comes_from(&name, &[crate::exceptions::Origin::UsrLocal]));
                let others = crate::perms::others_write(m.mode()) && !held;
                let group = crate::perms::group_write(m.mode()) && m.gid() != 0 && !staff && !held;
                if others || ctx.sys.is_live() && (group || m.uid() != 0) {
                    let which = match (name == walked, missing) {
                        (true, _) => "a folder".to_string(),
                        (false, true) => format!("a folder that is not there yet and can be made, since {name}"),
                        (false, false) => format!("a folder below {name}, which"),
                    };
                    return Some(format!(
                        "{which} that others than root can write to (owner {}:{}, mode {})",
                        m.uid(),
                        m.gid(),
                        mode_string(m.mode())
                    ));
                }
                below_is_roots = !ctx.sys.is_live() || m.uid() == 0;
            }
            Err(_) => {
                missing = true;
                below_is_roots = false;
            }
        }
        at = at.parent()?;
    }
}

/// /etc/ld.so.conf, the files it includes and /etc/ld.so.conf.d/*: library search paths. ldconfig
/// also puts folders given on its command line in the cache, so the cache is compared with them.
fn check_ld_conf(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = vec!["/etc/ld.so.conf".to_string()];
    files.extend(listed(ctx, col, "/etc/ld.so.conf.d").into_iter().map(|n| format!("/etc/ld.so.conf.d/{n}")));
    let listed = files.len();
    let mut seen: HashSet<String> = files.iter().cloned().collect();
    let mut configured: Vec<String> = LIBRARY_DEFAULTS.iter().map(|d| d.to_string()).collect();
    let mut at = 0;
    let mut cut = false;
    while at < files.len() {
        let path = files[at].clone();
        at += 1;
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if at > listed {
            record_as(ctx, col, &path, "ld-include");
        } else {
            record(ctx, col, &path);
        }
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("hwcap ") {
                continue;
            }
            if let Some(patterns) = line.strip_prefix("include ").or_else(|| line.strip_prefix("include\t")) {
                // relative to the folder of the file that names it
                let base = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/etc");
                for pattern in patterns.split_whitespace() {
                    let pattern =
                        if pattern.starts_with('/') { pattern.to_string() } else { format!("{base}/{pattern}") };
                    for file in expand_glob(ctx, col, &pattern) {
                        if seen.insert(file.clone()) {
                            add_included(col, &mut files, listed, "ld.so.conf", &mut cut, file);
                        }
                    }
                }
                continue;
            }
            // "folder=type" is an old form
            let dir = line.split('=').next().unwrap_or(line).trim();
            configured.push(dir.to_string());
            if let Some(why) = unsafe_library_folder(ctx, dir) {
                col.push(
                    Finding::new(Severity::High, MODULE, "PERS-LDCONF", format!("Library search path in an unusual place: {dir}"))
                        .path(&path)
.evidence(format!("{path}:{}: {dir}\n{why}", i + 1))
                        .about([format!("{path}: {dir}")])
                        .description("ld.so.conf lists folders where the system looks for shared libraries, setuid programs included. A library put in this folder replaces a real one for every program – a rootkit technique, and a way to become root.")
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("ls -ld").arg(dir)),
                );
            }
        }
    }
    check_library_cache(ctx, col, &configured);
}

/// The folders of `ldconfig -p`'s libraries that no configured folder holds (a folder holds what
/// is in it and below it, such as glibc's `glibc-hwcaps`). Folders are compared as walked.
pub fn cache_folders_outside(listing: &str, configured: &[String], walked: impl Fn(&str) -> String) -> Vec<String> {
    let configured: Vec<String> = configured.iter().map(|d| walked(d.trim_end_matches('/'))).collect();
    let mut out: Vec<String> = listing
        .lines()
        .filter_map(|line| line.split_once(" => ").and_then(|(_, library)| library.trim().rsplit_once('/')))
        .map(|(folder, _)| folder.to_string())
        .filter(|folder| {
            let real = walked(folder);
            !configured.iter().any(|d| real == *d || real.starts_with(&format!("{d}/")))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn check_library_cache(ctx: &ScanCtx, col: &mut Collector, configured: &[String]) {
    if !ctx.sys.is_live() {
        return;
    }
    let Some(bin) = crate::external_tools::find_binary("ldconfig") else { return };
    let listing = match crate::external_tools::run_capture(&bin, &["-p"], 30) {
        Ok(output) => output.stdout,
        Err(e) => {
            col.note(format!("The library cache could not be listed: {e}"));
            return;
        }
    };
    for folder in cache_folders_outside(&listing, configured, |d| system::walked(ctx, d)) {
        let unsafe_why = unsafe_library_folder(ctx, &folder);
        col.push(
            Finding::new(
                if unsafe_why.is_some() { Severity::High } else { Severity::Medium },
                MODULE,
                "PERS-LDCACHE",
                format!("The library cache holds a folder no configuration names: {folder}"),
            )
            .evidence(format!("ldconfig -p lists libraries in {folder}{}", unsafe_why.map(|w| format!("\n{w}")).unwrap_or_default()))
            .about([&folder])
            .description("Every program, setuid programs too, can load libraries from the folders in the cache. A folder that no ld.so.conf file names was put there by running ldconfig with it; running ldconfig without it removes it.")
            .verify(Verify::cmd("ldconfig -p | grep -F").arg(&folder))
            .verify(Verify::cmd("ls -ld").arg(&folder)),
        );
    }
}

fn check_ld_preload(ctx: &ScanCtx, col: &mut Collector) {
    let path = "/etc/ld.so.preload";
    let Ok(text) = ctx.sys.read_string(path) else { return };
    record(ctx, col, path);
    let libs: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if libs.is_empty() {
        return;
    }
    // a line may name several libraries; a replaced library file is also a change
    let about: Vec<String> = libs
        .iter()
        .flat_map(|line| line.split([' ', '\t', ':']).filter(|l| !l.is_empty()))
        .map(|lib| {
            match lib.starts_with('/').then(|| ctx.sys.sha256_real(&ctx.sys.path(lib), 64 * 1024 * 1024)).flatten() {
                Some(hash) => format!("{lib} (sha256 {hash})"),
                None => format!("{lib} (content not checked)"),
            }
        })
        .collect();
    col.push(
        Finding::new(Severity::Critical, MODULE, "PERS-LDPRELOAD", "/etc/ld.so.preload loads libraries into every program")
            .path(path)
.evidence(format!("{path}:\n{}", libs.join("\n")))
            .about(about)
            .description("Libraries in /etc/ld.so.preload are loaded into every dynamically linked program. It is the most common method for user-mode rootkits to hide files, processes and connections.")
            .verify(Verify::cmd("cat").arg(path))
            .verify_all(libs.iter().map(|l| Verify::cmd("ls -l").arg(l).and(Verify::cmd("dpkg -S").arg(l)))),
    );
}
